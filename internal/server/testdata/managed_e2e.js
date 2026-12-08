// Full-stack end-to-end driver for the server tests, built on Microsoft's Dev Tunnels SDK.
//
// Usage: E2E_USER_TOKEN=<token> node managed_e2e.js <service-url>
//
// Unlike the relay-only driver, nothing is faked here. The SDK's own management client
// talks to the management API under test to create a tunnel with a port, obtain host
// and connect tokens and register the host endpoint; the SDK host and client then meet
// through the relay under test and push data through the forwarded port. Finally the
// tunnel is listed and deleted. The result is printed on stdout as one JSON line.
//
// The SDK packages are resolved through NODE_PATH, which the Go test points at the
// node_modules of internal/relay/testdata/sdk.
'use strict';

const crypto = require('crypto');
const net = require('net');
const { ManagementApiVersions, TunnelManagementHttpClient } = require('@microsoft/dev-tunnels-management');
const { TunnelRelayTunnelClient, TunnelRelayTunnelHost } = require('@microsoft/dev-tunnels-connections');

const serviceUrl = process.argv[2];
const userToken = process.env.E2E_USER_TOKEN;
if (!serviceUrl || !userToken) {
	console.error('usage: E2E_USER_TOKEN=<token> node managed_e2e.js <service-url>');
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
	const management = new TunnelManagementHttpClient(
		'vstunnel-e2e/0.1',
		ManagementApiVersions.Version20230927preview,
		async () => `Bearer ${userToken}`,
		serviceUrl,
	);
	if (trace) {
		management.trace = (message) => console.error(`[management] ${message}`);
	}
	const echoServer = await startEchoServer();
	const port = echoServer.address().port;

	// Host side: create the tunnel with its port and a host token, then go online.
	const tunnel = await management.createTunnel(
		{ name: 'e2e', ports: [{ portNumber: port }] },
		{ tokenScopes: ['host'], includePorts: true },
	);
	const host = new TunnelRelayTunnelHost(management, trace);
	await host.connect(tunnel);

	// Client side: look the tunnel up again, as a separate process would, asking for a
	// connect token. The endpoint the host registered comes back with it.
	const lookedUp = await management.getTunnel(
		{ tunnelId: tunnel.tunnelId, clusterId: tunnel.clusterId },
		{ tokenScopes: ['connect'], includePorts: true },
	);
	const client = new TunnelRelayTunnelClient(management, trace);
	client.acceptLocalConnectionsForForwardedPorts = false;
	await client.connect(lookedUp);
	await client.waitForForwardedPort(port);
	const stream = await client.connectToForwardedPort(port);

	const payload = crypto.randomBytes(PAYLOAD_SIZE);
	const echoed = await echoThrough(stream, payload);

	const listed = (await management.listTunnels()).some((t) => t.tunnelId === tunnel.tunnelId);

	stream.destroy();
	await client.dispose();
	await host.dispose();
	echoServer.close();

	const deleted = await management.deleteTunnel(tunnel);
	let goneStatus;
	try {
		await management.getTunnel({ tunnelId: tunnel.tunnelId, clusterId: tunnel.clusterId });
	} catch (err) {
		goneStatus = err && err.response ? err.response.status : String(err);
	}

	return {
		ok: echoed.equals(payload) && listed && deleted === true && goneStatus === 404,
		bytes: echoed.length,
		tunnelId: tunnel.tunnelId,
		clusterId: tunnel.clusterId,
		tokenScopes: Object.keys(tunnel.accessTokens || {}).concat(Object.keys(lookedUp.accessTokens || {})),
		endpoints: (lookedUp.endpoints || []).length,
		listed,
		deleted,
		goneStatus,
		hostProtocol: host.connectionProtocol,
		clientProtocol: client.connectionProtocol,
	};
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
