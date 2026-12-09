'use strict';

const crypto = require('crypto');
const addressRfc2822 = require('address-rfc2822');

// Headers that describe the message envelope/transport (kept in the outer
// message). Everything else — the Content-* headers and any header not listed
// here — goes inside the encrypted MIME entity, hidden from every hop.
const TRANSPORT_HEADERS = new Set([
    'from', 'to', 'cc', 'bcc', 'subject', 'date', 'message-id',
    'reply-to', 'in-reply-to', 'references', 'return-path',
    'received', 'dkim-signature', 'arc-seal', 'arc-message-signature',
    'arc-authentication-results', 'authentication-results',
    'x-anon-forward', 'x-pgp-encryption-failed',
]);

function isTransportHeader(name) {
    return TRANSPORT_HEADERS.has(name) || name.startsWith('x-');
}

// Header protection (RFC 9788): the header fields copied into the encrypted
// part, which a supporting mail client shows instead of the outer ones — what
// it displays (From, To, Cc, Subject, Date) and what it replies and threads
// with (Reply-To, Message-ID, In-Reply-To, References).
const PROTECTED_HEADERS = new Set([
    'from', 'to', 'cc', 'subject', 'date', 'message-id',
    'reply-to', 'in-reply-to', 'references',
]);

// RFC 9788 §3.2.1: the outer Subject of a message whose subject is encrypted.
const OBSCURED_SUBJECT = '[...]';

// Address fields whose display names are kept inside only. The sender writes
// them (often the account name the user gave the sender) and delivery never
// reads them. From keeps its name: the sender's address usually gives it away
// anyway, and the inbox list shows it.
const NAMED_RECIPIENT_HEADERS = new Set(['to', 'cc']);

// RFC 5322 §3.6.3: the recipient field of a message that shows no recipient
const NO_VISIBLE_RECIPIENTS = 'undisclosed-recipients:;';

// A local part that needs no quotes: an RFC 5322 dot-atom, plus RFC 6532
// non-ASCII (here the latin1 characters of its UTF-8 bytes)
const DOT_ATOM_LOCAL = /^[\w!#$%&'*+/=?^`{|}~\u0080-ÿ-]+(?:\.[\w!#$%&'*+/=?^`{|}~\u0080-ÿ-]+)*$/;

// Header lines are folded before this length (RFC 5322 §2.1.1)
const FOLD_AT = 78;

// The fields of a CRLF-joined header block, in order: { name (lower case),
// line (the whole field, folded continuation lines included) }. A line without
// a colon gets the name ''.
function splitHeaderFields(headerBlock) {
    const fields = [];
    for (const line of headerBlock.split('\r\n')) {
        if (/^[ \t]/.test(line)) {
            // Continuation of the previous field
            if (fields.length > 0) fields[fields.length - 1].line += '\r\n' + line;
            continue;
        }
        const colonIdx = line.indexOf(':');
        fields.push({ name: colonIdx > 0 ? line.slice(0, colonIdx).trim().toLowerCase() : '', line });
    }
    return fields;
}

// "Name: value" of a field line, normalised for HP-Outer (RFC 9788 §2.2.1)
function fieldNameAndValue(line) {
    const colonIdx = line.indexOf(':');
    return `${line.slice(0, colonIdx).trim()}: ${line.slice(colonIdx + 1).replace(/^[ \t]+/, '')}`;
}

// An address as written in a header. The parser returns local parts unquoted,
// so one that is not a dot-atom ("john doe"@example.com) is quoted again.
function formatAddrSpec(address) {
    const at = address.lastIndexOf('@');
    const local = address.slice(0, at);
    if (DOT_ATOM_LOCAL.test(local)) return address;
    return `"${local.replace(/[\\"]/g, '\\$&')}"${address.slice(at)}`;
}

// The addresses of an address-list value, without display names or comments
// ("John Doe <shop@anon.li>" gives "shop@anon.li"). A group gives its members.
// Empty when the value does not parse.
function bareAddresses(value) {
    let entries;
    try {
        entries = addressRfc2822.parse(value);
    } catch (_err) {
        return [];
    }
    return entries
        .flatMap(entry => entry.addresses ?? [entry])
        .map(entry => entry.address)
        .filter(address => address?.includes('@'))
        .map(formatAddrSpec);
}

// A To or Cc field line with only its addresses, folded. A field without a
// parseable address becomes "undisclosed-recipients:;" rather than staying as
// it was, so no name is left outside.
function withoutDisplayNames(line) {
    const colonIdx = line.indexOf(':');
    const name = line.slice(0, colonIdx).trim();
    const addresses = bareAddresses(line.slice(colonIdx + 1).replace(/\r\n(?=[ \t])/g, ''));
    if (addresses.length === 0) return `${name}: ${NO_VISIBLE_RECIPIENTS}`;

    const lines = [];
    let current = `${name}:`;
    addresses.forEach((address, i) => {
        const piece = ` ${address}${i < addresses.length - 1 ? ',' : ''}`;
        if (i > 0 && current.length + piece.length > FOLD_AT) {
            lines.push(current);
            current = '';
        }
        current += piece;
    });
    lines.push(current);
    return lines.join('\r\n');
}

exports.OBSCURED_SUBJECT = OBSCURED_SUBJECT;

/**
 * Split a raw RFC 5322 message into transport headers (outer) and
 * the MIME entity (Content-Type + body, to be encrypted).
 *
 * @param {Buffer} rawMessage  Full message (headers + \r\n\r\n + body)
 * @returns {{ transportHeaders: string, mimeEntity: Buffer }}
 */
exports.extractMimeEntity = function (rawMessage) {
    const eoh = rawMessage.indexOf('\r\n\r\n');
    if (eoh === -1) throw new Error('Could not find end of headers');

    // latin1: keeps every header byte as it was (encoded back with latin1)
    const headerBlock = rawMessage.slice(0, eoh).toString('latin1');
    const body = rawMessage.slice(eoh + 4);               // after \r\n\r\n

    const transportLines = [];
    const contentLines = [];
    for (const { name, line } of splitHeaderFields(headerBlock)) {
        (isTransportHeader(name) ? transportLines : contentLines).push(line);
    }

    // The MIME entity = content headers + \r\n\r\n + body
    const contentHeader = contentLines.length > 0
        ? contentLines.join('\r\n') + '\r\n'
        : '';
    const mimeEntity = Buffer.concat([
        Buffer.from(contentHeader + '\r\n', 'latin1'),
        body,
    ]);

    return {
        transportHeaders: transportLines.join('\r\n'),
        mimeEntity,
    };
};

/**
 * Encrypt the subject (header protection, RFC 9788 §5.2.1): wrap the MIME
 * entity in a multipart/mixed part that carries the real From, To, Cc,
 * Subject, Date, Reply-To and threading headers, obscure the outer Subject
 * to "[...]", and drop the display names from the outer To and Cc (their
 * addresses stay). Mail clients that support protected headers show the inner
 * Subject and names once they decrypt the message; the others show "[...]"
 * and the bare addresses.
 *
 * The wrapper is the root of the encrypted payload, marked hp="cipher"
 * (RFC 9788) and protected-headers="v1" (the earlier scheme Thunderbird and
 * other OpenPGP clients read; unknown parameters are ignored, so carrying both
 * is safe). Wrapping instead of annotating the entity's own Content-Type keeps
 * a signed or already-encrypted original intact. HP-Outer fields record what
 * the outer header section exposes, so a client can tell which fields were
 * obscured.
 *
 * Takes the final outer header block (every per-copy change applied) and the
 * entity from extractMimeEntity; returns both rewritten.
 *
 * @param {string} transportHeaders
 * @param {Buffer} mimeEntity
 * @returns {{ transportHeaders: string, mimeEntity: Buffer }}
 */
exports.protectHeaders = function (transportHeaders, mimeEntity) {
    const fields = splitHeaderFields(transportHeaders);

    // Outer: every Subject (including the obsolete "Subject :" form) becomes one
    // obscured Subject; a message without a Subject gets none. To and Cc keep
    // only their addresses.
    const outer = fields
        .filter(f => f.name !== 'subject')
        .map(f => (NAMED_RECIPIENT_HEADERS.has(f.name) ? { name: f.name, line: withoutDisplayNames(f.line) } : f));
    if (fields.some(f => f.name === 'subject')) outer.push({ name: 'subject', line: `Subject: ${OBSCURED_SUBJECT}` });

    const boundary = `hp-${crypto.randomUUID()}`;
    const inner = [
        ...fields.filter(f => PROTECTED_HEADERS.has(f.name)).map(f => f.line),
        `Content-Type: multipart/mixed; boundary="${boundary}"; hp="cipher"; protected-headers="v1"`,
        'MIME-Version: 1.0',
        ...outer.filter(f => PROTECTED_HEADERS.has(f.name)).map(f => `HP-Outer: ${fieldNameAndValue(f.line)}`),
    ];

    return {
        transportHeaders: outer.map(f => f.line).join('\r\n'),
        mimeEntity: Buffer.concat([
            Buffer.from(`${inner.join('\r\n')}\r\n\r\n--${boundary}\r\n`, 'latin1'),
            mimeEntity,
            Buffer.from(`\r\n--${boundary}--\r\n`, 'latin1'),
        ]),
    };
};

/**
 * Build a PGP/MIME message (RFC 3156 §4) from transport headers
 * and an ASCII-armored PGP encrypted block.
 *
 * @param {string} transportHeaders  Original transport headers (From, To, Subject…)
 * @param {string} encryptedArmor    ASCII-armored PGP message
 * @returns {string} Complete RFC 5322 message ready for delivery (header text
 *          as produced by extractMimeEntity, so encode it with 'latin1')
 */
exports.buildPgpMimeMessage = function (transportHeaders, encryptedArmor) {
    const boundary = `pgpmime-${crypto.randomUUID()}`;

    const headers = [
        transportHeaders,
        `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
        'MIME-Version: 1.0',
    ].join('\r\n');

    const body = [
        `--${boundary}`,
        'Content-Type: application/pgp-encrypted',
        'Content-Description: PGP/MIME version identification',
        '',
        'Version: 1',
        '',
        `--${boundary}`,
        'Content-Type: application/octet-stream; name="encrypted.asc"',
        'Content-Description: OpenPGP encrypted message',
        'Content-Disposition: inline; filename="encrypted.asc"',
        '',
        encryptedArmor,
        '',
        `--${boundary}--`,
        '',
    ].join('\r\n');

    return headers + '\r\n\r\n' + body;
};
