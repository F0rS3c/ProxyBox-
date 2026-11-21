const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const forge = require('node-forge');

const CERTS_DIR = path.join(process.cwd(), 'certs');
const CA_CERT_PATH = path.join(CERTS_DIR, 'ca.crt');
const CA_KEY_PATH = path.join(CERTS_DIR, 'ca.key');

let caCert = null;
let caKey = null;
let caPem = null;
const leafCache = new Map();
const MAX_LEAF_CACHE = 500;

function ensureCertsDir() {
  if (!fs.existsSync(CERTS_DIR)) {
    fs.mkdirSync(CERTS_DIR, { recursive: true, mode: 0o700 });
  }
}

function randomSerial() {
  const bytes = forge.random.getBytesSync(16);
  let hex = forge.util.bytesToHex(bytes);
  // Ensure positive integer by clearing MSB
  const firstByte = parseInt(hex.slice(0, 2), 16) & 0x7f;
  hex = firstByte.toString(16).padStart(2, '0') + hex.slice(2);
  return hex;
}

/**
 * Loads the existing local root CA or generates a new one on first run.
 */
function initCA() {
  ensureCertsDir();

  if (fs.existsSync(CA_CERT_PATH) && fs.existsSync(CA_KEY_PATH)) {
    caPem = fs.readFileSync(CA_CERT_PATH, 'utf8');
    const keyPem = fs.readFileSync(CA_KEY_PATH, 'utf8');
    caCert = forge.pki.certificateFromPem(caPem);
    caKey = forge.pki.privateKeyFromPem(keyPem);
    return getCaStatus();
  }

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = randomSerial();

  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  cert.validity.notAfter = new Date(now.getTime() + 3650 * 24 * 60 * 60 * 1000);

  const attrs = [
    { name: 'commonName', value: 'ProxyBox Local Root CA' },
    { name: 'organizationName', value: 'ProxyBox Self-Hosted' },
    { name: 'organizationalUnitName', value: 'Local Security Proxy' }
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);

  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' }
  ]);

  cert.sign(keys.privateKey, forge.md.sha256.create());

  caPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(keys.privateKey);

  fs.writeFileSync(CA_CERT_PATH, caPem, { mode: 0o644 });
  fs.writeFileSync(CA_KEY_PATH, keyPem, { mode: 0o600 });

  caCert = cert;
  caKey = keys.privateKey;
  return getCaStatus();
}

function getCaStatus() {
  const exists = fs.existsSync(CA_CERT_PATH) && fs.existsSync(CA_KEY_PATH);
  if (!exists || !caCert) {
    return {
      exists: false,
      certPath: CA_CERT_PATH,
      commonName: null,
      validAfter: null,
      fingerprint: null
    };
  }

  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(caCert)).getBytes();
  const md = forge.md.sha256.create();
  md.update(der);
  const fingerprint = md.digest().toHex().match(/.{2}/g).join(':').toUpperCase();

  return {
    exists: true,
    certPath: CA_CERT_PATH,
    commonName: 'ProxyBox Local Root CA',
    validAfter: caCert.validity.notAfter.toISOString(),
    fingerprint
  };
}

function getCaCertPem() {
  if (!caPem) initCA();
  return caPem;
}

/**
 * Generates (or returns cached) TLS SecureContext for a given hostname,
 * signed by ProxyBox's local root CA.
 */
function getHostSecureContext(hostname) {
  if (!caCert || !caKey) initCA();
  const cleanHost = hostname.toLowerCase();

  if (leafCache.has(cleanHost)) {
    return leafCache.get(cleanHost);
  }

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = randomSerial();

  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  cert.validity.notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

  cert.setSubject([
    { name: 'commonName', value: cleanHost },
    { name: 'organizationName', value: 'ProxyBox Leaf Cert' }
  ]);
  cert.setIssuer(caCert.subject.attributes);

  const altName = net.isIP(cleanHost)
    ? { type: 7, ip: cleanHost }
    : { type: 2, value: cleanHost };

  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames: [altName] }
  ]);

  cert.sign(caKey, forge.md.sha256.create());

  const leafCertPem = forge.pki.certificateToPem(cert);
  const leafKeyPem = forge.pki.privateKeyToPem(keys.privateKey);

  const ctx = tls.createSecureContext({
    key: leafKeyPem,
    cert: leafCertPem,
    ca: caPem
  });

  if (leafCache.size >= MAX_LEAF_CACHE) {
    const oldestKey = leafCache.keys().next().value;
    leafCache.delete(oldestKey);
  }
  leafCache.set(cleanHost, { ctx, cert: leafCertPem, key: leafKeyPem });
  return leafCache.get(cleanHost);
}

module.exports = {
  initCA,
  getCaStatus,
  getCaCertPem,
  getHostSecureContext
};
