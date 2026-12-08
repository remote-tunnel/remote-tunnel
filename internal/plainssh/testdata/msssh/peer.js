// Interop peer for the plainssh tests, built on Microsoft's dev-tunnels-ssh.
//
// Usage: node peer.js <relay|host>
//
// It listens on a loopback port, prints {"port":N} on stdout, and serves one SSH
// session per TCP connection with security disabled, i.e. the Dev Tunnels V1
// configuration (SshSessionConfiguration(false)).
//
//   relay: acts as the SSH server and opens a client-ssh-session-stream channel.
//   host:  acts as the SSH client and accepts client-ssh-session-stream channels.
//
// Every channel echoes what it receives. The process exits when stdin closes.
'use strict';

const net = require('net');
const ssh = require('@microsoft/dev-tunnels-ssh');

const CHANNEL_TYPE = 'client-ssh-session-stream';
const role = process.argv[2];
if (role !== 'relay' && role !== 'host') {
	console.error('usage: node peer.js <relay|host>');
	process.exit(2);
}

function echo(channel) {
	// Serialize the replies so data, EOF and close keep their order.
	let queue = Promise.resolve();
	const enqueue = (step) => {
		queue = queue.then(step).catch((err) => console.error(`channel error: ${err}`));
	};
	channel.onDataReceived((data) => {
		// The library may reuse the buffer after the handler returns.
		const copy = Buffer.from(data);
		enqueue(async () => {
			await channel.send(copy);
			channel.adjustWindow(copy.length);
		});
	});
	channel.onEof(() => {
		enqueue(async () => {
			// An empty send is how this library signals EOF.
			await channel.send(Buffer.alloc(0));
			await channel.close();
		});
	});
}

function newSession() {
	const config = new ssh.SshSessionConfiguration(false);
	const session = role === 'relay' ? new ssh.SshServerSession(config) : new ssh.SshClientSession(config);
	if (process.env.PEER_TRACE) {
		session.trace = (level, eventId, message, err) => {
			console.error(`[trace ${level} ${eventId}] ${message}${err ? ` ${err}` : ''}`);
		};
	}
	return session;
}

async function serve(socket) {
	const session = newSession();
	if (role === 'host') {
		session.onChannelOpening((e) => {
			if (!e.isRemoteRequest) {
				return;
			}
			if (e.channel.channelType !== CHANNEL_TYPE) {
				e.failureReason = ssh.SshChannelOpenFailureReason.unknownChannelType;
				e.failureDescription = `unknown channel type: ${e.channel.channelType}`;
				return;
			}
			echo(e.channel);
		});
	}
	await session.connect(new ssh.NodeStream(socket));
	if (role === 'relay') {
		echo(await session.openChannel(CHANNEL_TYPE));
	}
}

const server = net.createServer((socket) => {
	serve(socket).catch((err) => {
		console.error(`session error: ${err && err.stack ? err.stack : err}`);
		socket.destroy();
	});
});
server.listen(0, '127.0.0.1', () => {
	process.stdout.write(`${JSON.stringify({ port: server.address().port })}\n`);
});

process.stdin.on('end', () => process.exit(0));
process.stdin.resume();
