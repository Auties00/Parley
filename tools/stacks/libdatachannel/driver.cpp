// parley-libdatachannel: a libdatachannel peer that the stacks tests of Parley drive as a black box, over standard input
// and output, with the line protocol of tools/stacks/README.md. It offers or answers, creates data channels and
// reports what it received.
//
// libdatachannel runs libjuice for ICE, OpenSSL for DTLS and usrsctp for SCTP: usrsctp is the SCTP engine of Firefox,
// written independently of the dcSCTP line Parley's SCTP descends from.

#include <rtc/rtc.hpp>
#include <rtc/version.h>

#include <openssl/evp.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace {

// The largest payload whose bytes a message event carries, besides its length and digest.
constexpr size_t inlineLimit = 4096;

std::mutex outputMutex;

const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string encode(const unsigned char *data, size_t size) {
	std::string out;
	out.reserve((size + 2) / 3 * 4);
	for (size_t i = 0; i < size; i += 3) {
		unsigned value = data[i] << 16;
		if (i + 1 < size)
			value |= data[i + 1] << 8;
		if (i + 2 < size)
			value |= data[i + 2];
		out.push_back(alphabet[(value >> 18) & 63]);
		out.push_back(alphabet[(value >> 12) & 63]);
		out.push_back(i + 1 < size ? alphabet[(value >> 6) & 63] : '=');
		out.push_back(i + 2 < size ? alphabet[value & 63] : '=');
	}
	return out;
}

std::string encode(const std::string &value) {
	return encode(reinterpret_cast<const unsigned char *>(value.data()), value.size());
}

std::vector<unsigned char> decode(const std::string &text) {
	std::vector<unsigned char> out;
	unsigned value = 0;
	int bits = 0;
	for (char c : text) {
		int digit;
		if (c >= 'A' && c <= 'Z')
			digit = c - 'A';
		else if (c >= 'a' && c <= 'z')
			digit = c - 'a' + 26;
		else if (c >= '0' && c <= '9')
			digit = c - '0' + 52;
		else if (c == '+')
			digit = 62;
		else if (c == '/')
			digit = 63;
		else if (c == '=')
			break;
		else
			throw std::invalid_argument("not base64");
		value = (value << 6) | digit;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back(static_cast<unsigned char>((value >> bits) & 0xff));
		}
	}
	return out;
}

std::string sha256(const unsigned char *data, size_t size) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	if (EVP_Digest(data, size, digest, &length, EVP_sha256(), nullptr) != 1)
		throw std::runtime_error("SHA-256 failed");
	static const char hex[] = "0123456789abcdef";
	std::string out;
	for (unsigned int i = 0; i < length; ++i) {
		out.push_back(hex[digest[i] >> 4]);
		out.push_back(hex[digest[i] & 15]);
	}
	return out;
}

// Writes one event line: a verb and its fields, given as key, value pairs.
void emit(const std::string &verb, const std::vector<std::string> &fields = {}) {
	std::ostringstream line;
	line << verb;
	for (size_t i = 0; i + 1 < fields.size(); i += 2)
		line << ' ' << fields[i] << '=' << fields[i + 1];
	line << '\n';
	std::lock_guard<std::mutex> lock(outputMutex);
	std::cout << line.str() << std::flush;
}

void fail(const std::string &message) { emit("error", {"message", encode(message)}); }

template <typename T> std::string optionalValue(const std::optional<T> &value) {
	return value ? std::to_string(*value) : std::string("-");
}

struct Command {
	std::string verb;
	std::map<std::string, std::string> fields;

	std::string text(const std::string &key) const {
		auto found = fields.find(key);
		if (found == fields.end())
			throw std::invalid_argument(verb + ": no field " + key);
		auto bytes = decode(found->second);
		return std::string(bytes.begin(), bytes.end());
	}

	std::vector<unsigned char> bytes(const std::string &key) const {
		auto found = fields.find(key);
		if (found == fields.end())
			throw std::invalid_argument(verb + ": no field " + key);
		return decode(found->second);
	}

	bool flag(const std::string &key) const {
		auto found = fields.find(key);
		return found != fields.end() && found->second == "1";
	}

	std::optional<unsigned> number(const std::string &key) const {
		auto found = fields.find(key);
		if (found == fields.end() || found->second == "-")
			return std::nullopt;
		return static_cast<unsigned>(std::stoul(found->second));
	}
};

Command parse(const std::string &line) {
	Command command;
	std::istringstream words(line);
	words >> command.verb;
	std::string word;
	while (words >> word) {
		auto separator = word.find('=');
		if (separator != std::string::npos)
			command.fields[word.substr(0, separator)] = word.substr(separator + 1);
	}
	return command;
}

void reportMessage(const std::string &label, const rtc::message_variant &message) {
	std::vector<std::string> fields{"label", encode(label)};
	const unsigned char *data;
	size_t size;
	if (std::holds_alternative<std::string>(message)) {
		const auto &value = std::get<std::string>(message);
		data = reinterpret_cast<const unsigned char *>(value.data());
		size = value.size();
		fields.insert(fields.end(), {"kind", "text"});
	} else {
		const auto &value = std::get<rtc::binary>(message);
		data = reinterpret_cast<const unsigned char *>(value.data());
		size = value.size();
		fields.insert(fields.end(), {"kind", "binary"});
	}
	fields.insert(fields.end(), {"len", std::to_string(size), "sha256", sha256(data, size)});
	if (size <= inlineLimit)
		fields.insert(fields.end(), {"data", encode(data, size)});
	emit("message", fields);
}

const char *stateName(rtc::PeerConnection::State state) {
	switch (state) {
	case rtc::PeerConnection::State::New:
		return "new";
	case rtc::PeerConnection::State::Connecting:
		return "connecting";
	case rtc::PeerConnection::State::Connected:
		return "connected";
	case rtc::PeerConnection::State::Disconnected:
		return "disconnected";
	case rtc::PeerConnection::State::Failed:
		return "failed";
	case rtc::PeerConnection::State::Closed:
		return "closed";
	}
	return "unknown";
}

std::string candidateText(const rtc::Candidate &candidate) {
	const char *type = "unknown";
	switch (candidate.type()) {
	case rtc::Candidate::Type::Host:
		type = "host";
		break;
	case rtc::Candidate::Type::ServerReflexive:
		type = "srflx";
		break;
	case rtc::Candidate::Type::PeerReflexive:
		type = "prflx";
		break;
	case rtc::Candidate::Type::Relayed:
		type = "relay";
		break;
	default:
		break;
	}
	std::string protocol = "udp";
	std::string tcpType = "-";
	switch (candidate.transportType()) {
	case rtc::Candidate::TransportType::Udp:
		break;
	case rtc::Candidate::TransportType::TcpActive:
		protocol = "tcp";
		tcpType = "active";
		break;
	case rtc::Candidate::TransportType::TcpPassive:
		protocol = "tcp";
		tcpType = "passive";
		break;
	case rtc::Candidate::TransportType::TcpSo:
		protocol = "tcp";
		tcpType = "so";
		break;
	default:
		protocol = "unknown";
		break;
	}
	return encode(std::string(type) + "," + protocol + "," + tcpType + "," + candidate.address().value_or("-") +
	              "," + optionalValue(candidate.port()));
}

class Peer {
public:
	Peer() {
		rtc::Configuration config;
		config.disableAutoNegotiation = true;
		pc = std::make_shared<rtc::PeerConnection>(config);
		pc->onStateChange([](rtc::PeerConnection::State state) { emit("state", {"pc", stateName(state)}); });
		pc->onGatheringStateChange([this](rtc::PeerConnection::GatheringState state) {
			if (state == rtc::PeerConnection::GatheringState::Complete) {
				std::lock_guard<std::mutex> lock(mutex);
				gathered = true;
				changed.notify_all();
			}
		});
		pc->onDataChannel([this](std::shared_ptr<rtc::DataChannel> channel) {
			auto reliability = channel->reliability();
			std::optional<unsigned> lifetime;
			if (reliability.maxPacketLifeTime)
				lifetime = static_cast<unsigned>(reliability.maxPacketLifeTime->count());
			emit("datachannel", {"label", encode(channel->label()), "sid", optionalValue(channel->stream()),
			                     "ordered", reliability.unordered ? "0" : "1", "maxRetransmits",
			                     optionalValue(reliability.maxRetransmits), "maxPacketLifeTime",
			                     optionalValue(lifetime), "protocol", encode(channel->protocol()), "negotiated",
			                     "0"});
			add(channel);
			if (channel->isOpen())
				emit("open", {"label", encode(channel->label()), "sid", optionalValue(channel->stream())});
		});
	}

	void handle(const Command &command) {
		if (command.verb == "channel") {
			rtc::DataChannelInit init;
			init.reliability.unordered = !command.flag("ordered");
			if (auto retransmits = command.number("maxRetransmits"))
				init.reliability.maxRetransmits = *retransmits;
			if (auto lifetime = command.number("maxPacketLifeTime"))
				init.reliability.maxPacketLifeTime = std::chrono::milliseconds(*lifetime);
			init.protocol = command.text("protocol");
			init.negotiated = command.flag("negotiated");
			if (auto id = command.number("sid"))
				init.id = static_cast<uint16_t>(*id);
			auto label = command.text("label");
			auto channel = pc->createDataChannel(label, init);
			add(channel);
			emit("created", {"label", encode(label), "sid", optionalValue(channel->stream())});
		} else if (command.verb == "offer") {
			pc->setLocalDescription(rtc::Description::Type::Offer);
			emit("offer", {"sdp", encode(awaitGathered())});
		} else if (command.verb == "answer") {
			pc->setRemoteDescription(rtc::Description(command.text("sdp"), rtc::Description::Type::Offer));
			pc->setLocalDescription(rtc::Description::Type::Answer);
			emit("answer", {"sdp", encode(awaitGathered())});
		} else if (command.verb == "accept") {
			pc->setRemoteDescription(rtc::Description(command.text("sdp"), rtc::Description::Type::Answer));
			emit("accepted");
		} else if (command.verb == "send") {
			auto label = command.text("label");
			auto channel = find(label);
			auto data = command.bytes("data");
			auto kind = command.fields.find("kind");
			if (kind != command.fields.end() && kind->second == "text")
				channel->send(std::string(data.begin(), data.end()));
			else
				channel->send(reinterpret_cast<const std::byte *>(data.data()), data.size());
			emit("sent", {"label", encode(label)});
		} else if (command.verb == "close") {
			auto label = command.text("label");
			find(label)->close();
			emit("closing", {"label", encode(label)});
		} else if (command.verb == "stats") {
			rtc::Candidate local, remote;
			std::vector<std::string> fields{"iceRole", "-"};
			if (pc->getSelectedCandidatePair(&local, &remote))
				fields.insert(fields.end(), {"local", candidateText(local), "remote", candidateText(remote)});
			emit("stats", fields);
		} else {
			throw std::invalid_argument("unknown command " + command.verb);
		}
	}

	void close() { pc->close(); }

private:
	std::shared_ptr<rtc::PeerConnection> pc;
	std::mutex mutex;
	std::condition_variable changed;
	bool gathered = false;
	std::map<std::string, std::shared_ptr<rtc::DataChannel>> channels;

	void add(const std::shared_ptr<rtc::DataChannel> &channel) {
		auto label = channel->label();
		{
			std::lock_guard<std::mutex> lock(mutex);
			channels[label] = channel;
		}
		std::weak_ptr<rtc::DataChannel> weak = channel;
		channel->onOpen([label, weak] {
			auto strong = weak.lock();
			emit("open", {"label", encode(label), "sid", strong ? optionalValue(strong->stream()) : "-"});
		});
		channel->onMessage([label](rtc::message_variant message) { reportMessage(label, message); });
		channel->onClosed([label] { emit("closed", {"label", encode(label)}); });
		channel->onError([label](std::string error) { fail(label + ": " + error); });
	}

	std::shared_ptr<rtc::DataChannel> find(const std::string &label) {
		std::lock_guard<std::mutex> lock(mutex);
		auto found = channels.find(label);
		if (found == channels.end())
			throw std::invalid_argument("no channel " + label);
		return found->second;
	}

	// Waits for gathering to complete, so the description returned carries every candidate.
	std::string awaitGathered() {
		std::unique_lock<std::mutex> lock(mutex);
		if (!changed.wait_for(lock, std::chrono::seconds(30), [this] { return gathered; }))
			throw std::runtime_error("gathering did not complete in 30 s");
		lock.unlock();
		auto description = pc->localDescription();
		if (!description)
			throw std::runtime_error("no local description");
		return std::string(*description);
	}
};

} // namespace

int main() {
	// Standard output carries the protocol, so the library logs to standard error
	rtc::InitLogger(rtc::LogLevel::Warning, [](rtc::LogLevel, std::string message) {
		std::lock_guard<std::mutex> lock(outputMutex);
		std::cerr << message << std::endl;
	});
	Peer peer;
	emit("ready", {"stack", "libdatachannel", "version", RTC_VERSION});
	std::string line;
	while (std::getline(std::cin, line)) {
		if (line.find_first_not_of(" \t\r") == std::string::npos)
			continue;
		auto command = parse(line);
		if (command.verb == "quit")
			break;
		try {
			peer.handle(command);
		} catch (const std::exception &error) {
			fail(error.what());
		}
	}
	peer.close();
	return 0;
}
