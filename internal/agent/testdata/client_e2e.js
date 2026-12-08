// End-to-end driver for the agent tests: a Microsoft Dev Tunnels SDK client against the
// Go agent.
//
// Usage: E2E_USER_TOKEN=<token> node client_e2e.js <service-url> <tunnel-id> <port>
//
// The Go test runs the tunnel server and an agent that exposes an echo server on
// <port>. This script looks the tunnel up with the SDK's management client, connects
// with TunnelRelayTunnelClient and pushes data through the forwarded port. On the way
// the SDK verifies the agent's host key against the one published in the endpoint and
// negotiates encryption with the agent's SSH server. The result is printed on stdout as
// one JSON line.
//
// The SDK packages are resolved through NODE_PATH, which the Go test points at the
// node_modules of internal/relay/testdata/sdk.
'use strict';

const crypto = require('crypto');
const { ManagementApiVersions, TunnelManagementHttpClient } = require('@microsoft/dev-tunnels-management');
const { TunnelRelayTunnelClient } = require('@microsoft/dev-tunnels-connections');

const [serviceUrl, tunnelId, portArg] = process.argv.slice(2);
const port = Number(portArg);
const userToken = process.env.E2E_USER_TOKEN;
if (!serviceUrl || !tunnelId || !Number.isInteger(port) || !userToken) {
	console.error('usage: E2E_USER_TOKEN=<token> node client_e2e.js <service-url> <tunnel-id> <port>');
	process.exit(2);
}

const PAYLOAD_SIZE = 2 * 1024 * 1024 + 123;
const TIMEOUT_MS = 30_000;

const trace = process.env.SDK_TRACE
	? (level, eventId, message, err) => console.error(`[trace ${level} ${eventId}] ${message}${err ? ` ${err}` : ''}`)
	: undefined;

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

	// The cluster id is not known up front. It only matters for the request URL, which
	// the SDK leaves alone for a localhost service, so any well-formed value works here
	// and the real one comes back in the response.
	const tunnel = await management.getTunnel(
		{ tunnelId, clusterId: 'vst1' },
		{ tokenScopes: ['connect'], includePorts: true },
	);
	const endpoint = (tunnel.endpoints || [])[0];

	const client = new TunnelRelayTunnelClient(management, trace);
	client.acceptLocalConnectionsForForwardedPorts = false;
	await client.connect(tunnel);
	await client.waitForForwardedPort(port);

	// Two connections one after the other, as an editor makes several to one server.
	const sizes = [];
	let intact = true;
	for (let i = 0; i < 2; i++) {
		const stream = await client.connectToForwardedPort(port);
		const payload = crypto.randomBytes(PAYLOAD_SIZE + i);
		const echoed = await echoThrough(stream, payload);
		intact = intact && echoed.equals(payload);
		sizes.push(echoed.length);
		stream.destroy();
	}

	const result = {
		ok: intact,
		sizes,
		clusterId: tunnel.clusterId,
		hostKeyPublished: Boolean(endpoint && endpoint.hostPublicKeys && endpoint.hostPublicKeys.length === 1),
		ports: (tunnel.ports || []).map((p) => p.portNumber),
		clientProtocol: client.connectionProtocol,
	};
	await client.dispose();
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
