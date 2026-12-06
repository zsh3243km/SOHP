
'use strict';

const net = require('net');
const tls = require('tls');
const dns = require('dns').promises;

const CONFIG = {
  host: process.env.LISTEN_HOST || '0.0.0.0',
  port: Number(process.env.SOCKS_PORT || process.env.LISTEN_PORT || process.env.PORT || 1080),

  upstreamHost: process.env.UPSTREAM_HOST || '',
  upstreamPort: Number(process.env.UPSTREAM_PORT || 443),
  upstreamUser: process.env.UPSTREAM_USER || '',
  upstreamPass: process.env.UPSTREAM_PASS || '',

  socksUser: process.env.SOCKS_USER || '',
  socksPass: process.env.SOCKS_PASS || '',

  directIPv6: process.env.DIRECT_IPV6 !== 'false',
  directIPv6Timeout: Number(process.env.DIRECT_IPV6_TIMEOUT_MS || 5000),
  connectTimeout: Number(process.env.CONNECT_TIMEOUT_MS || 15000),
  maxConnections: Number(process.env.MAX_CONNECTIONS || 500)
};

let activeConnections = 0;

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

function safeDestroy(socket) {
  if (socket && !socket.destroyed) socket.destroy();
}

function makeError(message, code = 1) {
  const err = new Error(message);
  err.socksCode = code;
  return err;
}

/*
 * Buffered socket reader.
 * This handles SOCKS messages split across multiple TCP packets.
 */
class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.ended = false;
    this.error = null;

    this.onData = (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.flush();
    };

    this.onEnd = () => {
      this.ended = true;
      this.flush();
    };

    this.onError = (err) => {
      this.error = err;
      this.flush();
    };

    socket.on('data', this.onData);
    socket.on('end', this.onEnd);
    socket.on('error', this.onError);
  }

  flush() {
    while (this.waiters.length) {
      const waiter = this.waiters[0];

      if (this.buffer.length >= waiter.size) {
        this.waiters.shift();
        const result = this.buffer.subarray(0, waiter.size);
        this.buffer = this.buffer.subarray(waiter.size);
        waiter.resolve(result);
        continue;
      }

      if (this.error) {
        this.waiters.shift();
        waiter.reject(this.error);
        continue;
      }

      if (this.ended) {
        this.waiters.shift();
        waiter.reject(new Error('Unexpected socket end'));
        continue;
      }

      break;
    }
  }

  read(size) {
    if (this.buffer.length >= size) {
      const result = this.buffer.subarray(0, size);
      this.buffer = this.buffer.subarray(size);
      return Promise.resolve(result);
    }

    if (this.error) return Promise.reject(this.error);
    if (this.ended) return Promise.reject(new Error('Unexpected socket end'));

    return new Promise((resolve, reject) => {
      this.waiters.push({ size, resolve, reject });
    });
  }

  takeRemaining() {
    const result = this.buffer;
    this.buffer = Buffer.alloc(0);
    return result;
  }

  detach() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('end', this.onEnd);
    this.socket.removeListener('error', this.onError);
  }
}

function connectSocket(options, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(options);
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      safeDestroy(socket);
      reject(new Error('Connection timed out'));
    }, timeoutMs);

    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });

    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

function connectTLS(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false
    });

    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      safeDestroy(socket);
      reject(new Error('Upstream TLS connection timed out'));
    }, timeoutMs);

    socket.once('secureConnect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });

    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

function ipv6Target(host, port) {
  return `[${host}]:${port}`;
}

async function connectDirectIPv6(host, port) {
  if (!CONFIG.directIPv6) {
    throw new Error('Direct IPv6 is disabled');
  }

  const addresses = [];

  if (net.isIP(host) === 6) {
    addresses.push(host);
  } else {
    try {
      const records = await dns.resolve6(host);
      for (const record of records) {
        if (!addresses.includes(record)) addresses.push(record);
      }
    } catch (err) {
      throw new Error(`No usable AAAA record for ${host}: ${err.message}`);
    }
  }

  if (!addresses.length) {
    throw new Error(`No IPv6 address found for ${host}`);
  }

  let lastError;

  for (const address of addresses) {
    try {
      log('[ROUTE] Trying direct IPv6:', address, 'port:', port);

      const socket = await connectSocket({
        host: address,
        port,
        family: 6
      }, CONFIG.directIPv6Timeout);

      log('[ROUTE] Direct IPv6 connected:', address);
      return socket;
    } catch (err) {
      lastError = err;
      log('[ROUTE] Direct IPv6 failed:', address, err.message);
    }
  }

  throw lastError || new Error('All direct IPv6 attempts failed');
}

async function connectThroughUpstream(host, port) {
  if (!CONFIG.upstreamHost) {
    throw new Error('UPSTREAM_HOST is not configured');
  }

  const socket = await connectTLS(
    CONFIG.upstreamHost,
    CONFIG.upstreamPort,
    CONFIG.connectTimeout
  );

  const target = net.isIP(host) === 6
    ? ipv6Target(host, port)
    : `${host}:${port}`;

  let request =
    `CONNECT ${target} HTTP/1.1\r\n` +
    `Host: ${target}\r\n` +
    `Proxy-Connection: Keep-Alive\r\n`;

  if (CONFIG.upstreamUser) {
    const token = Buffer.from(
      `${CONFIG.upstreamUser}:${CONFIG.upstreamPass}`
    ).toString('base64');

    request += `Proxy-Authorization: Basic ${token}\r\n`;
  }

  request += '\r\n';

  socket.write(request);

  const response = await readHTTPResponse(socket, CONFIG.connectTimeout);

  if (response.statusCode !== 200) {
    safeDestroy(socket);
    throw new Error(
      `Upstream CONNECT rejected: ${response.statusLine}`
    );
  }

  log('[ROUTE] Upstream CONNECT established:', target);

  if (response.remaining.length) {
    socket.unshift(response.remaining);
  }

  return socket;
}

function readHTTPResponse(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    let settled = false;

    const timer = setTimeout(() => {
      finish(new Error('Upstream HTTP response timed out'));
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('end', onEnd);
    }

    function finish(err, result) {
      if (settled) return;
      settled = true;
      cleanup();

      if (err) reject(err);
      else resolve(result);
    }

    function onError(err) {
      finish(err);
    }

    function onEnd() {
      finish(new Error('Upstream closed before CONNECT response'));
    }

    function onData(chunk) {
      buffer = Buffer.concat([buffer, chunk]);

      if (buffer.length > 65536) {
        return finish(new Error('Upstream response headers too large'));
      }

      const marker = buffer.indexOf('\r\n\r\n');
      if (marker === -1) return;

      const headerBuffer = buffer.subarray(0, marker);
      const remaining = buffer.subarray(marker + 4);
      const headerText = headerBuffer.toString('latin1');
      const lines = headerText.split('\r\n');
      const statusLine = lines[0] || '';
      const match = statusLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);

      if (!match) {
        return finish(new Error(`Invalid upstream response: ${statusLine}`));
      }

      finish(null, {
        statusCode: Number(match[1]),
        statusLine,
        headers: lines.slice(1),
        remaining
      });
    }

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
  });
}

function sendSocksReply(client, code, bindAddress = '0.0.0.0', bindPort = 0) {
  const family = net.isIP(bindAddress);

  if (family === 6) {
    const normalized = bindAddress.split(':');
    const expanded = [];

    for (const part of normalized) {
      if (part === '') continue;
      expanded.push(part.padStart(4, '0'));
    }

    const groups = expanded.slice(-8);
    while (groups.length < 8) groups.unshift('0000');

    const address = Buffer.alloc(16);
    groups.forEach((group, i) => {
      address.writeUInt16BE(parseInt(group, 16) || 0, i * 2);
    });

    const reply = Buffer.alloc(22);
    reply[0] = 5;
    reply[1] = code;
    reply[2] = 0;
    reply[3] = 4;
    address.copy(reply, 4);
    reply.writeUInt16BE(bindPort, 20);
    client.write(reply);
    return;
  }

  const parts = bindAddress.split('.').map(Number);
  const reply = Buffer.alloc(10);

  reply[0] = 5;
  reply[1] = code;
  reply[2] = 0;
  reply[3] = 1;

  for (let i = 0; i < 4; i++) {
    reply[4 + i] = Number.isFinite(parts[i]) ? parts[i] : 0;
  }

  reply.writeUInt16BE(bindPort, 8);
  client.write(reply);
}

async function readSocksDestination(reader) {
  const header = await reader.read(4);

  const version = header[0];
  const command = header[1];
  const reserved = header[2];
  const addressType = header[3];

  if (version !== 5 || reserved !== 0) {
    throw makeError('Invalid SOCKS5 request', 1);
  }

  if (command !== 1) {
    throw makeError('Only CONNECT is supported', 7);
  }

  let host;

  if (addressType === 1) {
    const address = await reader.read(4);
    host = [...address].join('.');
  } else if (addressType === 3) {
    const lengthBuffer = await reader.read(1);
    const length = lengthBuffer[0];

    if (!length) throw makeError('Empty domain name', 8);

    const domain = await reader.read(length);
    host = domain.toString('utf8');
  } else if (addressType === 4) {
    const address = await reader.read(16);
    const groups = [];

    for (let i = 0; i < 16; i += 2) {
      groups.push(address.readUInt16BE(i).toString(16));
    }

    host = groups.join(':');
  } else {
    throw makeError('Unsupported address type', 8);
  }

  const portBuffer = await reader.read(2);
  const port = portBuffer.readUInt16BE(0);

  if (!port) throw makeError('Invalid destination port', 1);

  return { host, port, addressType };
}

async function handleClient(client) {
  activeConnections++;

  client.setNoDelay(true);
  client.setKeepAlive(true, 30000);

  let remote = null;
  let reader = null;
  let handedOff = false;

  const close = () => {
    if (remote && !remote.destroyed) remote.destroy();
    if (!client.destroyed) client.destroy();
  };

  client.once('close', () => {
    activeConnections--;
    if (remote && !remote.destroyed) remote.destroy();
  });

  client.once('error', (err) => {
    log('[CLIENT] Socket error:', err.message);
  });

  try {
    reader = new SocketReader(client);

    // SOCKS5 greeting
    const greeting = await reader.read(2);

    if (greeting[0] !== 5) {
      throw makeError('Unsupported SOCKS version', 1);
    }

    const methodCount = greeting[1];
    if (methodCount < 1) throw makeError('No authentication methods', 1);

    const methods = await reader.read(methodCount);

    const authRequired = Boolean(CONFIG.socksUser);
    const wantedMethod = authRequired ? 2 : 0;

    if (!methods.includes(wantedMethod)) {
      client.write(Buffer.from([5, 255]));
      throw new Error('Client does not support required authentication method');
    }

    client.write(Buffer.from([5, wantedMethod]));

    // RFC 1929 username/password authentication
    if (wantedMethod === 2) {
      const authHeader = await reader.read(2);

      if (authHeader[0] !== 1) {
        throw makeError('Invalid authentication version', 1);
      }

      const username = (await reader.read(authHeader[1])).toString('utf8');
      const passwordLength = (await reader.read(1))[0];
      const password = (await reader.read(passwordLength)).toString('utf8');

      const valid =
        username === CONFIG.socksUser &&
        password === CONFIG.socksPass;

      client.write(Buffer.from([1, valid ? 0 : 1]));

      if (!valid) throw new Error('SOCKS authentication failed');
    }

    const destination = await readSocksDestination(reader);
    const { host, port } = destination;

    log('[SOCKS] CONNECT request:', host, port);

    const clientPendingData = reader.takeRemaining();
    reader.detach();

    let routeError;

    // Prefer direct IPv6 whenever the destination has IPv6.
    if (CONFIG.directIPv6) {
      try {
        remote = await connectDirectIPv6(host, port);
      } catch (err) {
        routeError = err;
        log('[ROUTE] Direct IPv6 unavailable; trying upstream:', err.message);
      }
    }

    // IPv4 destinations, or IPv6 direct connection failures, use upstream.
    if (!remote) {
      try {
        remote = await connectThroughUpstream(host, port);
      } catch (err) {
        log('[UPSTREAM] CONNECT failed:', err.message);
        throw makeError('All connection routes failed', 5);
      }
    }

    if (client.destroyed || !remote || remote.destroyed) {
      throw new Error('Connection closed before tunnel setup');
    }

    const address = remote.localAddress || '0.0.0.0';
    const localPort = remote.localPort || 0;

    sendSocksReply(client, 0, address, localPort);

    if (clientPendingData.length) {
      remote.write(clientPendingData);
    }

    handedOff = true;

    client.pipe(remote);
    remote.pipe(client);

    remote.on('error', (err) => {
      log('[REMOTE] Socket error:', err.message);
      safeDestroy(client);
    });

    client.on('error', () => safeDestroy(remote));

    client.on('close', () => safeDestroy(remote));
    remote.on('close', () => safeDestroy(client));

    log('[SOCKS] Tunnel established:', host, port);
  } catch (err) {
    log('[SOCKS] Connection failed:', err.message);

    if (!client.destroyed && !handedOff) {
      const code = Number.isInteger(err.socksCode) ? err.socksCode : 1;

      try {
        sendSocksReply(client, code);
      } catch (_) {}

      safeDestroy(client);
    }

    safeDestroy(remote);
    if (reader) reader.detach();
  }
}

const server = net.createServer((client) => {
  if (activeConnections >= CONFIG.maxConnections) {
    log('[SERVER] Maximum connections reached');
    safeDestroy(client);
    return;
  }

  handleClient(client).catch((err) => {
    log('[FATAL] Client handler error:', err.message);
    safeDestroy(client);
  });
});

server.on('error', (err) => {
  log('[SERVER] Error:', err.message);
});

server.listen(CONFIG.port, CONFIG.host, () => {
  log(`[SERVER] SOCKS5 listening on ${CONFIG.host}:${CONFIG.port}`);
  log('[CONFIG] Direct IPv6:', CONFIG.directIPv6);
  log('[CONFIG] Upstream:', CONFIG.upstreamHost || 'NOT CONFIGURED');
  log('[CONFIG] SOCKS authentication:', CONFIG.socksUser ? 'enabled' : 'disabled');
});

process.on('SIGTERM', () => {
  log('[SERVER] SIGTERM received');
  server.close(() => process.exit(0));
});

process.on('SIGINT', () => {
  log('[SERVER] SIGINT received');
  server.close(() => process.exit(0));
});
