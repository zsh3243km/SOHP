
/**
 * SOCKS5 over HTTPS Proxy
 * Railway compatible
 * Node.js 18+
 * No external dependencies
 *
 * Environment Variables:
 *
 * UPSTREAM_HOST       HTTPS proxy hostname/IP
 * UPSTREAM_PORT       HTTPS proxy port
 * UPSTREAM_USER       Optional upstream username
 * UPSTREAM_PASS       Optional upstream password
 *
 * SOCKS_PORT          SOCKS5 internal port
 * LISTEN_PORT         Alternative port
 * PORT                Railway fallback port
 * LISTEN_HOST         Default 0.0.0.0
 *
 * SOCKS_USER          Optional SOCKS5 username
 * SOCKS_PASS          Optional SOCKS5 password
 *
 * CONNECT_TIMEOUT_MS  Default 15000
 */

'use strict';

const net = require('node:net');
const tls = require('node:tls');

const config = {
  upstreamHost: process.env.UPSTREAM_HOST,
  upstreamPort: Number(process.env.UPSTREAM_PORT || 443),

  upstreamUser: process.env.UPSTREAM_USER || '',
  upstreamPass: process.env.UPSTREAM_PASS || '',

  listenHost: process.env.LISTEN_HOST || '0.0.0.0',

  listenPort: Number(
    process.env.SOCKS_PORT ||
    process.env.LISTEN_PORT ||
    process.env.PORT ||
    1080
  ),

  socksUser: process.env.SOCKS_USER || '',
  socksPass: process.env.SOCKS_PASS || '',

  timeout: Number(process.env.CONNECT_TIMEOUT_MS || 15000)
};

// Validate configuration

if (!config.upstreamHost) {
  console.error('ERROR: UPSTREAM_HOST is required');
  process.exit(1);
}

if (
  !Number.isInteger(config.upstreamPort) ||
  config.upstreamPort < 1 ||
  config.upstreamPort > 65535
) {
  console.error('ERROR: Invalid UPSTREAM_PORT');
  process.exit(1);
}

if (
  !Number.isInteger(config.listenPort) ||
  config.listenPort < 1 ||
  config.listenPort > 65535
) {
  console.error('ERROR: Invalid SOCKS_PORT');
  process.exit(1);
}

if (
  config.socksPass &&
  !config.socksUser
) {
  console.error('ERROR: SOCKS_USER is required when SOCKS_PASS is set');
  process.exit(1);
}

// Authentication is enabled if username exists.
// Password is allowed to be empty.
const authRequired = Boolean(config.socksUser);

// SOCKS5 reply

function reply(client, status) {
  if (client.destroyed) return;

  client.write(Buffer.from([
    5, status, 0, 1,
    0, 0, 0, 0, 0, 0
  ]));
}

// Parse SOCKS5 CONNECT request

function parseConnectRequest(buf) {
  if (buf.length < 4) return null;

  if (buf[0] !== 5) {
    throw Object.assign(
      new Error('Invalid SOCKS version'),
      { code: 1 }
    );
  }

  if (buf[1] !== 1 || buf[2] !== 0) {
    throw Object.assign(
      new Error('Only CONNECT supported'),
      { code: 7 }
    );
  }

  let host;
  let offset;

  // IPv4
  if (buf[3] === 1) {
    if (buf.length < 10) return null;

    host = [
      buf[4],
      buf[5],
      buf[6],
      buf[7]
    ].join('.');

    offset = 8;
  }

  // Domain
  else if (buf[3] === 3) {
    if (buf.length < 5) return null;

    const length = buf[4];

    if (buf.length < 5 + length + 2) {
      return null;
    }

    host = buf
      .subarray(5, 5 + length)
      .toString('utf8');

    offset = 5 + length;
  }

  // IPv6
  else if (buf[3] === 4) {
    if (buf.length < 22) return null;

    const groups = [];

    for (let i = 4; i < 20; i += 2) {
      groups.push(
        buf.readUInt16BE(i).toString(16)
      );
    }

    host = groups.join(':');
    offset = 20;
  }

  else {
    throw Object.assign(
      new Error('Unsupported address type'),
      { code: 8 }
    );
  }

  const port = buf.readUInt16BE(offset);

  if (!port) {
    throw Object.assign(
      new Error('Invalid destination port'),
      { code: 8 }
    );
  }

  return {
    host,
    port,
    length: offset + 2
  };
}

// HTTPS upstream connection

function connectThroughHttpsProxy(
  host,
  port,
  client,
  initialData,
  getPendingData
) {

  const upstream = tls.connect({
    host: config.upstreamHost,
    port: config.upstreamPort,

    servername: net.isIP(config.upstreamHost)
      ? undefined
      : config.upstreamHost,

    rejectUnauthorized: false
  });

  let response = Buffer.alloc(0);
  let finished = false;

  const timeout = setTimeout(() => {
    fail(new Error('HTTPS proxy connection timed out'));
  }, config.timeout);

  function cleanup() {
    clearTimeout(timeout);
    upstream.removeListener('error', fail);
  }

  function fail(error) {
    if (finished) return;

    finished = true;
    cleanup();

    console.error('[UPSTREAM]', error.message);

    upstream.destroy();

    if (!client.destroyed) {
      reply(client, 5);
      client.end();
    }
  }

  upstream.once('error', fail);

  upstream.once('secureConnect', () => {

    const authority = host.includes(':')
      ? `[${host}]`
      : host;

    const headers = [
      `CONNECT ${authority}:${port} HTTP/1.1`,
      `Host: ${authority}:${port}`,
      'Proxy-Connection: Keep-Alive'
    ];

    // Upstream authentication

    if (
      config.upstreamUser ||
      config.upstreamPass
    ) {

      const credentials = Buffer
        .from(
          `${config.upstreamUser}:${config.upstreamPass}`
        )
        .toString('base64');

      headers.push(
        `Proxy-Authorization: Basic ${credentials}`
      );
    }

    upstream.write(
      headers.join('\r\n') + '\r\n\r\n'
    );
  });

  function onResponse(chunk) {
    if (finished) return;

    response = Buffer.concat([
      response,
      chunk
    ]);

    if (response.length > 65536) {
      upstream.removeListener('data', onResponse);

      return fail(
        new Error('Proxy response headers too large')
      );
    }

    const boundary = response.indexOf('\r\n\r\n');

    if (boundary < 0) return;

    upstream.removeListener('data', onResponse);

    const header = response
      .subarray(0, boundary)
      .toString('latin1');

    const statusLine = header.split('\r\n')[0];

    const match = /^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/
      .exec(statusLine);

    const status = match
      ? Number(match[1])
      : 0;

    if (status !== 200) {

      finished = true;
      cleanup();

      console.error(
        '[UPSTREAM] CONNECT failed:',
        statusLine
      );

      reply(
        client,
        status === 407 ? 2 : 5
      );

      client.end();
      upstream.destroy();

      return;
    }

    finished = true;
    cleanup();

    const upstreamExtra = response.subarray(
      boundary + 4
    );

    reply(client, 0);

    if (upstreamExtra.length) {
      client.write(upstreamExtra);
    }

    const pending = getPendingData();

    if (initialData.length) {
      upstream.write(initialData);
    }

    if (pending.length) {
      upstream.write(pending);
    }

    // Establish bidirectional tunnel

    client.pipe(upstream);
    upstream.pipe(client);

    client.once('close', () => {
      upstream.destroy();
    });

    upstream.once('close', () => {
      client.destroy();
    });
  }

  upstream.on('data', onResponse);
}

// SOCKS5 server

const server = net.createServer((client) => {

  client.setNoDelay(true);

  let input = Buffer.alloc(0);

  let state = 'greeting';

  let pendingDuringConnect = Buffer.alloc(0);

  function onData(chunk) {

    if (state === 'connecting') {

      pendingDuringConnect = Buffer.concat([
        pendingDuringConnect,
        chunk
      ]);

      return;
    }

    if (state === 'tunnel') return;

    input = Buffer.concat([
      input,
      chunk
    ]);

    try {

      // SOCKS5 greeting

      if (state === 'greeting') {

        if (input.length < 2) return;

        if (input[0] !== 5) {
          return client.destroy();
        }

        const count = input[1];

        if (input.length < 2 + count) {
          return;
        }

        const methods = input.subarray(
          2,
          2 + count
        );

        // 0x02 = Username/Password
        // 0x00 = No authentication

        const selected = authRequired
          ? 2
          : 0;

        if (!methods.includes(selected)) {

          client.write(
            Buffer.from([5, 255])
          );

          return client.end();
        }

        client.write(
          Buffer.from([5, selected])
        );

        input = input.subarray(
          2 + count
        );

        state = authRequired
          ? 'auth'
          : 'request';
      }

      // Username / Password authentication
      // Empty password is explicitly supported.

      if (state === 'auth') {

        if (input.length < 2) return;

        if (input[0] !== 1) {
          return client.destroy();
        }

        const userLength = input[1];

        if (input.length < 2 + userLength + 1) {
          return;
        }

        const passLengthOffset = 2 + userLength;

        const passLength = input[passLengthOffset];

        if (
          input.length <
          passLengthOffset + 1 + passLength
        ) {
          return;
        }

        const username = input
          .subarray(2, 2 + userLength)
          .toString();

        const password = input
          .subarray(
            passLengthOffset + 1,
            passLengthOffset + 1 + passLength
          )
          .toString();

        input = input.subarray(
          passLengthOffset + 1 + passLength
        );

        const valid =
          username === config.socksUser &&
          password === config.socksPass;

        client.write(
          Buffer.from([1, valid ? 0 : 1])
        );

        if (!valid) {
          return client.end();
        }

        state = 'request';
      }

      // CONNECT request

      if (state === 'request') {

        const request = parseConnectRequest(input);

        if (!request) return;

        input = input.subarray(
          request.length
        );

        state = 'connecting';

        const firstPayload = input;

        input = Buffer.alloc(0);

        connectThroughHttpsProxy(
          request.host,
          request.port,
          client,
          firstPayload,

          () => {

            const queued = pendingDuringConnect;

            pendingDuringConnect = Buffer.alloc(0);

            state = 'tunnel';

            return queued;
          }
        );
      }

    } catch (error) {

      reply(
        client,
        error.code || 1
      );

      client.end();
    }
  }

  client.on('data', onData);

  client.on('error', () => {});
});

// Server events

server.on('error', (error) => {

  console.error(
    '[SERVER]',
    error.message
  );

  process.exitCode = 1;
});

// Start server

server.listen(
  config.listenPort,
  config.listenHost,
  () => {

    console.log('================================');
    console.log('       SOCKS5 OVER HTTPS');
    console.log('================================');

    console.log(
      `Listening: ${config.listenHost}:${config.listenPort}`
    );

    console.log(
      `Upstream: ${config.upstreamHost}:${config.upstreamPort}`
    );

    console.log(
      `Authentication: ${
        authRequired
          ? 'Username/Password (empty password allowed)'
          : 'Disabled'
      }`
    );

    console.log('================================');
  }
);
