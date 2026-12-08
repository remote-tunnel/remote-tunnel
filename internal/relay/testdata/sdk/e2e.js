// End-to-end driver for the relay tests, built on Microsoft's Dev Tunnels SDK.
//
// Usage: node e2e.js <relay-base-url> <tunnel-id> <host-token> <connect-token>
//
// It hosts a local TCP echo server through the tunnel with TunnelRelayTunnelHost,
// connects with TunnelRelayTunnelClient, pushes random data through the forwarded port
// and checks that it comes back intact. Both ends reach each other only through the
// relay under test. The result is printed on stdout as one JSON line.
//
// The SDK normally learns the relay URIs from the management service. Here a stand-in
// management client hands out URIs that point at the relay under test.
'use strict';

const crypto = require('crypto');
const net = require('net');
const { TunnelRelayTunnelClient, TunnelRelayTunnelHost } = require('@microsoft/dev-tunnels-connections');

const [relayBase, tunnelId, hostToken, connectToken] = process.argv.slice(2);
if (!relayBase || !tunnelId || !hostToken || !connectToken) {
	console.error('usage: node e2e.js <relay-base-url> <tunnel-id> <host-token> <connect-token>');
	process.exit(2);
}

const PAYLOAD_SIZE = 2 * 1024 * 1024 + 123;
const TIMEOUT_MS = 30_000;

const trace = process.env.SDK_TRACE
	? (level, eventId, message, err) => console.error(`[trace ${level} ${eventId}] ${message}${err ? ` ${err}` : ''}`)
	: undefined;

function startEchoServer() {
	return new Promise((resolve, reject) => {
		const server = net.createServer((socket) => {
			socket.on('error', () => {});
			socket.pipe(socket);
		});
		server.on('error', reject);
		server.listen(0, '127.0.0.1', () => resolve(server));
	});
}

// The subset of TunnelManagementClient the host and client sessions call.
function fakeManagementClient() {
	let registered;
	return {
		get endpoint() {
			return registered;
		},
		async updateTunnelEndpoint(tunnel, endpoint) {
			registered = {
				...endpoint,
				hostRelayUri: `${relayBase}/api/v1/Host/Connect/${tunnel.tunnelId}`,
				clientRelayUri: `${relayBase}/api/v1/Client/Connect/${tunnel.tunnelId}`,
			};
			return registered;
		},
		async deleteTunnelEndpoints() {
			registered = undefined;
			return true;
		},
		async getTunnel(tunnel) {
			return tunnel;
		},
		reportEvent() {},
	};
}

// Writes payload to an echoing stream and resolves with everything read back.
function echoThrough(stream, payload) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		let received = 0;
		stream.on('error', reject);
		stream.on('close', () => reject(new Error(`stream closed after ${received} of ${payload.length} bytes`)));
		stream.on('data', (chunk) => {
			chunks.push(chunk);
			received += chunk.length;
			if (received >= payload.length) {
				resolve(Buffer.concat(chunks));
			}
		});
		stream.write(payload);
	});
}

async function main() {
	const echoServer = await startEchoServer();
	const port = echoServer.address().port;
	const management = fakeManagementClient();

	const host = new TunnelRelayTunnelHost(management, trace);
	await host.connect({
		tunnelId,
		clusterId: 'local',
		accessTokens: { host: hostToken },
		ports: [{ portNumber: port }],
	});

	const client = new TunnelRelayTunnelClient(management, trace);
	// Hand the forwarded port to us as a stream instead of opening a local listener.
	client.acceptLocalConnectionsForForwardedPorts = false;
	await client.connect({
		tunnelId,
		clusterId: 'local',
		accessTokens: { connect: connectToken },
		endpoints: [management.endpoint],
		ports: [{ portNumber: port }],
	});
	await client.waitForForwardedPort(port);
	const stream = await client.connectToForwardedPort(port);

	const payload = crypto.randomBytes(PAYLOAD_SIZE);
	const echoed = await echoThrough(stream, payload);

	const result = {
		ok: echoed.equals(payload),
		bytes: echoed.length,
		hostProtocol: host.connectionProtocol,
		clientProtocol: client.connectionProtocol,
	};

	stream.destroy();
	await client.dispose();
	await host.dispose();
	echoServer.close();
	return result;
}

const timer = setTimeout(() => {
	process.stdout.write(`${JSON.stringify({ ok: false, error: `timed out after ${TIMEOUT_MS}ms` })}\n`);
	process.exit(1);
}, TIMEOUT_MS);

main().then(
	(result) => {
		clearTimeout(timer);
		process.stdout.write(`${JSON.stringify(result)}\n`);
		process.exit(result.ok ? 0 : 1);
	},
	(err) => {
		clearTimeout(timer);
		process.stdout.write(`${JSON.stringify({ ok: false, error: String(err && err.stack ? err.stack : err) })}\n`);
		process.exit(1);
	},
);
