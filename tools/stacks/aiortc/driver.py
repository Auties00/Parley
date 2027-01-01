"""An aiortc peer that the stacks tests of Parley drive as a black box, over standard input and output, with the line
protocol of tools/stacks/README.md: it offers or answers, creates data channels and reports what it received.

aiortc runs its own ICE (aioice), DTLS (pyOpenSSL) and SCTP, so every layer under Parley's data channels meets an
implementation of its own here. Run it with python -I.
"""
import asyncio
import base64
import hashlib
import sys
import threading

import aiortc
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription

# The largest payload whose bytes a message event carries, besides its length and digest.
INLINE_LIMIT = 4096

_output = threading.Lock()


def emit(verb, *fields):
    """Writes one event line: a verb and its fields, given as key, value pairs."""
    words = [verb]
    for index in range(0, len(fields) - 1, 2):
        words.append(f"{fields[index]}={fields[index + 1]}")
    with _output:
        sys.stdout.write(" ".join(words) + "\n")
        sys.stdout.flush()


def text(value):
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def flag(value):
    return "1" if value else "0"


def optional(value):
    return "-" if value is None else str(value)


def fail(error):
    emit("error", "message", text(f"{type(error).__name__}: {error}"))


def parse(line):
    words = line.split()
    fields = {}
    for word in words[1:]:
        key, separator, value = word.partition("=")
        if separator:
            fields[key] = value
    return words[0], fields


def decoded(fields, key):
    if key not in fields:
        raise ValueError(f"no field {key}")
    return base64.b64decode(fields[key])


def number(fields, key):
    value = fields.get(key, "-")
    return None if value == "-" else int(value)


def report_message(label, message):
    is_text = isinstance(message, str)
    data = message.encode("utf-8") if is_text else bytes(message)
    words = ["label", text(label), "kind", "text" if is_text else "binary", "len", str(len(data)), "sha256",
             hashlib.sha256(data).hexdigest()]
    if len(data) <= INLINE_LIMIT:
        words += ["data", base64.b64encode(data).decode("ascii")]
    emit("message", *words)


class Peer:
    def __init__(self):
        self.pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))
        self.channels = {}

        @self.pc.on("connectionstatechange")
        def on_state():
            emit("state", "pc", self.pc.connectionState)

        @self.pc.on("iceconnectionstatechange")
        def on_ice_state():
            emit("state", "ice", self.pc.iceConnectionState)

        @self.pc.on("datachannel")
        def on_channel(channel):
            emit("datachannel", "label", text(channel.label), "sid", optional(channel.id),
                 "ordered", flag(channel.ordered), "maxRetransmits", optional(channel.maxRetransmits),
                 "maxPacketLifeTime", optional(channel.maxPacketLifeTime), "protocol", text(channel.protocol),
                 "negotiated", flag(channel.negotiated))
            self.register(channel)
            if channel.readyState == "open":
                emit("open", "label", text(channel.label), "sid", optional(channel.id))

    def register(self, channel):
        label = channel.label
        self.channels[label] = channel

        @channel.on("open")
        def on_open():
            emit("open", "label", text(label), "sid", optional(channel.id))

        @channel.on("message")
        def on_message(message):
            report_message(label, message)

        @channel.on("close")
        def on_close():
            emit("closed", "label", text(label))

    def channel(self, fields):
        label = decoded(fields, "label").decode("utf-8")
        if label not in self.channels:
            raise ValueError(f"no channel {label!r}")
        return label, self.channels[label]

    async def handle(self, verb, fields):
        if verb == "channel":
            label = decoded(fields, "label").decode("utf-8")
            channel = self.pc.createDataChannel(
                label, ordered=fields.get("ordered") == "1", maxRetransmits=number(fields, "maxRetransmits"),
                maxPacketLifeTime=number(fields, "maxPacketLifeTime"),
                protocol=decoded(fields, "protocol").decode("utf-8"), negotiated=fields.get("negotiated") == "1",
                id=number(fields, "sid"))
            self.register(channel)
            emit("created", "label", text(label), "sid", optional(channel.id))
        elif verb == "offer":
            await self.pc.setLocalDescription(await self.pc.createOffer())
            emit("offer", "sdp", text(self.pc.localDescription.sdp))
        elif verb == "answer":
            offer = decoded(fields, "sdp").decode("utf-8")
            await self.pc.setRemoteDescription(RTCSessionDescription(sdp=offer, type="offer"))
            await self.pc.setLocalDescription(await self.pc.createAnswer())
            emit("answer", "sdp", text(self.pc.localDescription.sdp))
        elif verb == "accept":
            answer = decoded(fields, "sdp").decode("utf-8")
            await self.pc.setRemoteDescription(RTCSessionDescription(sdp=answer, type="answer"))
            emit("accepted")
        elif verb == "send":
            label, channel = self.channel(fields)
            data = decoded(fields, "data")
            channel.send(data.decode("utf-8") if fields.get("kind") == "text" else data)
            emit("sent", "label", text(label))
        elif verb == "close":
            label, channel = self.channel(fields)
            channel.close()
            emit("closing", "label", text(label))
        elif verb == "stats":
            transport = self.pc.sctp.transport.transport if self.pc.sctp else None
            emit("stats", "iceRole", transport.role if transport else "-")
        else:
            raise ValueError(f"unknown command {verb!r}")


def read_lines(loop, queue):
    for line in sys.stdin:
        if line.strip():
            loop.call_soon_threadsafe(queue.put_nowait, line)
    loop.call_soon_threadsafe(queue.put_nowait, None)


async def main():
    peer = Peer()
    emit("ready", "stack", "aiortc", "version", aiortc.__version__)
    loop = asyncio.get_running_loop()
    queue = asyncio.Queue()
    threading.Thread(target=read_lines, args=(loop, queue), daemon=True).start()
    while True:
        line = await queue.get()
        if line is None:
            break
        verb, fields = parse(line)
        if verb == "quit":
            break
        try:
            await peer.handle(verb, fields)
        except Exception as error:
            fail(error)
    await peer.pc.close()


if __name__ == "__main__":
    asyncio.run(main())
