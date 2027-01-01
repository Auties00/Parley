// Command parley-pion is a pion peer that the stacks tests of Parley drive as a black box, over standard input and
// output, with the line protocol of tools/stacks/README.md.
//
// In the default mode it is a pion/webrtc peer connection that offers or answers, creates data channels and reports
// what it received. With -mode sctp it is a bare pion/sctp association over one UDP socket, without ICE or DTLS, with
// pion/datachannel's DCEP on top, so Parley's SCTP and DCEP meet pion's directly.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/sctp"
	"github.com/pion/webrtc/v4"
)

// maxMessage is the largest message a read accepts; the tests send at most 1 MiB.
const maxMessage = 1 << 21

// inlineLimit is the largest payload whose bytes a message event carries, besides its length and digest.
const inlineLimit = 4096

var output = struct {
	sync.Mutex
	writer *bufio.Writer
}{writer: bufio.NewWriter(os.Stdout)}

// emit writes one event line: a verb and its fields, in the order given.
func emit(verb string, fields ...string) {
	output.Lock()
	defer output.Unlock()
	output.writer.WriteString(verb)
	for index := 0; index+1 < len(fields); index += 2 {
		output.writer.WriteString(" " + fields[index] + "=" + fields[index+1])
	}
	output.writer.WriteString("\n")
	output.writer.Flush()
}

func text(value string) string {
	return base64.StdEncoding.EncodeToString([]byte(value))
}

func flagValue(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func optional(value *uint16) string {
	if value == nil {
		return "-"
	}
	return strconv.Itoa(int(*value))
}

func fail(err error) {
	emit("error", "message", text(err.Error()))
}

// command is one line of input: a verb and its fields.
type command struct {
	verb   string
	fields map[string]string
}

func (c command) text(key string) (string, error) {
	value, present := c.fields[key]
	if !present {
		return "", fmt.Errorf("%s: no field %s", c.verb, key)
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	return string(decoded), err
}

func (c command) bytes(key string) ([]byte, error) {
	value, present := c.fields[key]
	if !present {
		return nil, fmt.Errorf("%s: no field %s", c.verb, key)
	}
	return base64.StdEncoding.DecodeString(value)
}

func (c command) flag(key string) bool {
	return c.fields[key] == "1"
}

// number returns a field that may be "-" for absent.
func (c command) number(key string) (*uint16, error) {
	value, present := c.fields[key]
	if !present || value == "-" {
		return nil, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("%s: field %s: %w", c.verb, key, err)
	}
	result := uint16(parsed)
	return &result, nil
}

func parse(line string) command {
	words := strings.Fields(line)
	result := command{fields: map[string]string{}}
	if len(words) == 0 {
		return result
	}
	result.verb = words[0]
	for _, word := range words[1:] {
		if key, value, found := strings.Cut(word, "="); found {
			result.fields[key] = value
		}
	}
	return result
}

// reportMessage emits a received message.
func reportMessage(label string, data []byte, isString bool) {
	digest := sha256.Sum256(data)
	kind := "binary"
	if isString {
		kind = "text"
	}
	fields := []string{"label", text(label), "kind", kind, "len", strconv.Itoa(len(data)), "sha256",
		hex.EncodeToString(digest[:])}
	if len(data) <= inlineLimit {
		fields = append(fields, "data", base64.StdEncoding.EncodeToString(data))
	}
	emit("message", fields...)
}

// version returns the version of a module this binary was built with.
func version(path string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, module := range info.Deps {
		if module.Path == path {
			if module.Replace != nil {
				return module.Replace.Version
			}
			return module.Version
		}
	}
	return "unknown"
}

func main() {
	mode := flag.String("mode", "pc", "pc (a peer connection) or sctp (a bare association over UDP)")
	lite := flag.Bool("lite", false, "pc: run ICE-lite")
	tcp := flag.Bool("tcp", false, "pc: use TCP only; without -tcp-passive pion gathers no candidate and connects "+
		"actively to the peer's passive ones")
	tcpPassive := flag.Bool("tcp-passive", false, "pc: with -tcp, gather passive TCP host candidates on a listener "+
		"of -tcp-address")
	tcpAddress := flag.String("tcp-address", "", "pc: the address the ICE-TCP listener binds")
	loopback := flag.Bool("loopback", false, "pc: gather loopback candidates too")
	remote := flag.String("remote", "", "sctp: the UDP address of the peer")
	role := flag.String("role", "client", "sctp: client (sends the INIT, opens even stream ids) or server")
	flag.Parse()
	var err error
	switch *mode {
	case "pc":
		err = runPeerConnection(*lite, *tcp, *tcpPassive, *tcpAddress, *loopback)
	case "sctp":
		err = runAssociation(*remote, *role)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fail(err)
		os.Exit(1)
	}
}

// commands reads standard input until quit or its end, calling handle for each command.
func commands(handle func(command) error) {
	reader := bufio.NewReaderSize(os.Stdin, 1<<16)
	for {
		line, err := reader.ReadString('\n')
		if strings.TrimSpace(line) != "" {
			parsed := parse(line)
			if parsed.verb == "quit" {
				return
			}
			if handleErr := handle(parsed); handleErr != nil {
				fail(handleErr)
			}
		}
		if err != nil {
			return
		}
	}
}

type peer struct {
	pc       *webrtc.PeerConnection
	mutex    sync.Mutex
	channels map[string]*webrtc.DataChannel
}

// newLogger returns the logger of every pion scope: standard error, which the tests keep as the driver's log, at info
// level at least, so a failure on pion's side leaves what pion saw; PION_LOG_DEBUG and PION_LOG_TRACE (pion/logging's
// own variables, a comma-separated list of scopes or "all") raise it further.
func newLogger() *logging.DefaultLoggerFactory {
	logger := logging.NewDefaultLoggerFactory()
	logger.Writer = os.Stderr
	if logger.DefaultLogLevel < logging.LogLevelInfo {
		logger.DefaultLogLevel = logging.LogLevelInfo
	}
	for scope, level := range logger.ScopeLevels {
		if level < logging.LogLevelInfo {
			logger.ScopeLevels[scope] = logging.LogLevelInfo
		}
	}
	return logger
}

func runPeerConnection(lite, tcp, tcpPassive bool, tcpAddress string, loopback bool) error {
	settings := webrtc.SettingEngine{LoggerFactory: newLogger()}
	settings.SetLite(lite)
	settings.SetIncludeLoopbackCandidate(loopback)
	if tcp {
		settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeTCP4})
	}
	if tcp && tcpPassive {
		listener, err := net.Listen("tcp4", net.JoinHostPort(tcpAddress, "0"))
		if err != nil {
			return err
		}
		defer listener.Close()
		settings.SetICETCPMux(ice.NewTCPMuxDefault(ice.TCPMuxParams{Listener: listener, ReadBufferSize: 64}))
	}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(settings))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return err
	}
	session := &peer{pc: pc, channels: map[string]*webrtc.DataChannel{}}
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		emit("state", "pc", state.String())
	})
	pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState) {
		emit("state", "ice", state.String())
	})
	pc.OnDataChannel(func(channel *webrtc.DataChannel) {
		emit("datachannel", "label", text(channel.Label()), "sid", optional(channel.ID()),
			"ordered", flagValue(channel.Ordered()), "maxRetransmits", optional(channel.MaxRetransmits()),
			"maxPacketLifeTime", optional(channel.MaxPacketLifeTime()), "protocol", text(channel.Protocol()),
			"negotiated", flagValue(channel.Negotiated()))
		session.register(channel)
	})
	emit("ready", "stack", "pion", "version", version("github.com/pion/webrtc/v4"),
		"sctp", version("github.com/pion/sctp"), "ice", version("github.com/pion/ice/v4"),
		"dtls", version("github.com/pion/dtls/v3"))
	commands(session.handle)
	return pc.Close()
}

func (p *peer) register(channel *webrtc.DataChannel) {
	label := channel.Label()
	p.mutex.Lock()
	p.channels[label] = channel
	p.mutex.Unlock()
	channel.OnOpen(func() {
		emit("open", "label", text(label), "sid", optional(channel.ID()))
	})
	channel.OnMessage(func(message webrtc.DataChannelMessage) {
		reportMessage(label, message.Data, message.IsString)
	})
	channel.OnClose(func() {
		emit("closed", "label", text(label))
	})
}

func (p *peer) channel(c command) (*webrtc.DataChannel, string, error) {
	label, err := c.text("label")
	if err != nil {
		return nil, "", err
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	channel, present := p.channels[label]
	if !present {
		return nil, label, fmt.Errorf("no channel %q", label)
	}
	return channel, label, nil
}

// local creates a description, applies it and waits for gathering to complete, so the description it returns carries
// every candidate.
func (p *peer) local(create func() (webrtc.SessionDescription, error)) (string, error) {
	description, err := create()
	if err != nil {
		return "", err
	}
	gathered := webrtc.GatheringCompletePromise(p.pc)
	if err = p.pc.SetLocalDescription(description); err != nil {
		return "", err
	}
	select {
	case <-gathered:
	case <-time.After(30 * time.Second):
		return "", errors.New("gathering did not complete in 30 s")
	}
	return p.pc.LocalDescription().SDP, nil
}

func (p *peer) handle(c command) error {
	switch c.verb {
	case "channel":
		label, err := c.text("label")
		if err != nil {
			return err
		}
		protocol, err := c.text("protocol")
		if err != nil {
			return err
		}
		ordered := c.flag("ordered")
		negotiated := c.flag("negotiated")
		init := webrtc.DataChannelInit{Ordered: &ordered, Protocol: &protocol, Negotiated: &negotiated}
		if init.MaxRetransmits, err = c.number("maxRetransmits"); err != nil {
			return err
		}
		if init.MaxPacketLifeTime, err = c.number("maxPacketLifeTime"); err != nil {
			return err
		}
		if init.ID, err = c.number("sid"); err != nil {
			return err
		}
		channel, err := p.pc.CreateDataChannel(label, &init)
		if err != nil {
			return err
		}
		p.register(channel)
		emit("created", "label", text(label), "sid", optional(channel.ID()))
	case "offer":
		sdp, err := p.local(func() (webrtc.SessionDescription, error) { return p.pc.CreateOffer(nil) })
		if err != nil {
			return err
		}
		emit("offer", "sdp", text(sdp))
	case "answer":
		offer, err := c.text("sdp")
		if err != nil {
			return err
		}
		if err = p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
			return err
		}
		sdp, err := p.local(func() (webrtc.SessionDescription, error) { return p.pc.CreateAnswer(nil) })
		if err != nil {
			return err
		}
		emit("answer", "sdp", text(sdp))
	case "accept":
		answer, err := c.text("sdp")
		if err != nil {
			return err
		}
		if err = p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
			return err
		}
		emit("accepted")
	case "send":
		channel, label, err := p.channel(c)
		if err != nil {
			return err
		}
		data, err := c.bytes("data")
		if err != nil {
			return err
		}
		if c.fields["kind"] == "text" {
			err = channel.SendText(string(data))
		} else {
			err = channel.Send(data)
		}
		if err != nil {
			return err
		}
		emit("sent", "label", text(label))
	case "close":
		channel, label, err := p.channel(c)
		if err != nil {
			return err
		}
		if err = channel.Close(); err != nil {
			return err
		}
		emit("closing", "label", text(label))
	case "stats":
		transport := p.pc.SCTP().Transport().ICETransport()
		fields := []string{"iceRole", transport.Role().String()}
		pair, err := transport.GetSelectedCandidatePair()
		if err == nil && pair != nil {
			fields = append(fields, "local", candidate(pair.Local), "remote", candidate(pair.Remote))
		}
		emit("stats", fields...)
	default:
		return fmt.Errorf("unknown command %q", c.verb)
	}
	return nil
}

// candidate describes a candidate as type,protocol,tcptype,address,port.
func candidate(c *webrtc.ICECandidate) string {
	tcpType := c.TCPType
	if tcpType == "" {
		tcpType = "-"
	}
	return text(strings.Join([]string{c.Typ.String(), c.Protocol.String(), tcpType, c.Address,
		strconv.Itoa(int(c.Port))}, ","))
}

type association struct {
	association *sctp.Association
	logger      logging.LoggerFactory
	mutex       sync.Mutex
	channels    map[string]*datachannel.DataChannel
	nextID      uint16
}

func runAssociation(remote, role string) error {
	address, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, address)
	if err != nil {
		return err
	}
	defer conn.Close()
	logger := newLogger()
	session := &association{logger: logger, channels: map[string]*datachannel.DataChannel{}}
	if role == "client" {
		session.nextID = 0
	} else {
		session.nextID = 1
	}
	emit("ready", "stack", "pion-sctp", "version", version("github.com/pion/sctp"),
		"datachannel", version("github.com/pion/datachannel"),
		"port", strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port))
	established := make(chan error, 1)
	go func() {
		config := sctp.Config{NetConn: conn, LoggerFactory: logger}
		var created *sctp.Association
		var startErr error
		if role == "client" {
			created, startErr = sctp.Client(config)
		} else {
			created, startErr = sctp.Server(config)
		}
		if startErr == nil {
			session.mutex.Lock()
			session.association = created
			session.mutex.Unlock()
			emit("state", "sctp", "established")
			go session.accept()
		}
		established <- startErr
	}()
	go func() {
		if err := <-established; err != nil {
			fail(err)
		}
	}()
	commands(session.handle)
	session.mutex.Lock()
	defer session.mutex.Unlock()
	if session.association != nil {
		return session.association.Close()
	}
	return nil
}

// accept reports every channel the peer opens, then reads it.
func (a *association) accept() {
	for {
		a.mutex.Lock()
		existing := make([]*datachannel.DataChannel, 0, len(a.channels))
		for _, channel := range a.channels {
			existing = append(existing, channel)
		}
		a.mutex.Unlock()
		channel, err := datachannel.Accept(a.association, &datachannel.Config{LoggerFactory: a.logger}, existing...)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				fail(err)
			}
			return
		}
		a.mutex.Lock()
		_, known := a.channels[channel.Config.Label]
		a.channels[channel.Config.Label] = channel
		a.mutex.Unlock()
		if known {
			continue
		}
		ordered, retransmits, lifetime := reliability(channel.Config.ChannelType, channel.Config.ReliabilityParameter)
		emit("datachannel", "label", text(channel.Config.Label), "sid", strconv.Itoa(int(channel.StreamIdentifier())),
			"ordered", flagValue(ordered), "maxRetransmits", retransmits, "maxPacketLifeTime", lifetime,
			"protocol", text(channel.Config.Protocol), "negotiated", "0",
			"priority", strconv.Itoa(int(channel.Config.Priority)), "type", strconv.Itoa(int(channel.Config.ChannelType)))
		go a.read(channel.Config.Label, channel)
	}
}

// reliability reads a DCEP channel type and reliability parameter as RFC 8832 section 5.1 defines them.
func reliability(channelType datachannel.ChannelType, parameter uint32) (bool, string, string) {
	ordered := channelType&0x80 == 0
	switch channelType & 0x7f {
	case 0x01:
		return ordered, strconv.FormatUint(uint64(parameter), 10), "-"
	case 0x02:
		return ordered, "-", strconv.FormatUint(uint64(parameter), 10)
	default:
		return ordered, "-", "-"
	}
}

func (a *association) read(label string, channel *datachannel.DataChannel) {
	buffer := make([]byte, maxMessage)
	for {
		n, isString, err := channel.ReadDataChannel(buffer)
		if err != nil {
			emit("closed", "label", text(label))
			return
		}
		reportMessage(label, buffer[:n], isString)
	}
}

func (a *association) handle(c command) error {
	a.mutex.Lock()
	ready := a.association != nil
	a.mutex.Unlock()
	if !ready {
		return fmt.Errorf("%s: the association is not established", c.verb)
	}
	switch c.verb {
	case "channel":
		label, err := c.text("label")
		if err != nil {
			return err
		}
		protocol, err := c.text("protocol")
		if err != nil {
			return err
		}
		retransmits, err := c.number("maxRetransmits")
		if err != nil {
			return err
		}
		lifetime, err := c.number("maxPacketLifeTime")
		if err != nil {
			return err
		}
		requested, err := c.number("sid")
		if err != nil {
			return err
		}
		config := &datachannel.Config{Label: label, Protocol: protocol, Negotiated: c.flag("negotiated"),
			LoggerFactory: a.logger}
		var channelType datachannel.ChannelType
		switch {
		case retransmits != nil:
			channelType = datachannel.ChannelTypePartialReliableRexmit
			config.ReliabilityParameter = uint32(*retransmits)
		case lifetime != nil:
			channelType = datachannel.ChannelTypePartialReliableTimed
			config.ReliabilityParameter = uint32(*lifetime)
		default:
			channelType = datachannel.ChannelTypeReliable
		}
		if !c.flag("ordered") {
			channelType |= 0x80
		}
		config.ChannelType = channelType
		if priority, present := c.fields["priority"]; present {
			parsed, parseErr := strconv.ParseUint(priority, 10, 16)
			if parseErr != nil {
				return parseErr
			}
			config.Priority = uint16(parsed)
		}
		a.mutex.Lock()
		id := a.nextID
		if requested != nil {
			id = *requested
		} else {
			a.nextID += 2
		}
		a.mutex.Unlock()
		channel, err := datachannel.Dial(a.association, id, config)
		if err != nil {
			return err
		}
		a.mutex.Lock()
		a.channels[label] = channel
		a.mutex.Unlock()
		emit("created", "label", text(label), "sid", strconv.Itoa(int(id)))
		go a.read(label, channel)
	case "send":
		label, err := c.text("label")
		if err != nil {
			return err
		}
		data, err := c.bytes("data")
		if err != nil {
			return err
		}
		a.mutex.Lock()
		channel, present := a.channels[label]
		a.mutex.Unlock()
		if !present {
			return fmt.Errorf("no channel %q", label)
		}
		if _, err = channel.WriteDataChannel(data, c.fields["kind"] == "text"); err != nil {
			return err
		}
		emit("sent", "label", text(label))
	case "close":
		label, err := c.text("label")
		if err != nil {
			return err
		}
		a.mutex.Lock()
		channel, present := a.channels[label]
		delete(a.channels, label)
		a.mutex.Unlock()
		if !present {
			return fmt.Errorf("no channel %q", label)
		}
		if err = channel.Close(); err != nil {
			return err
		}
		emit("closing", "label", text(label))
	default:
		return fmt.Errorf("unknown command %q", c.verb)
	}
	return nil
}
