'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const pgpMime = require('../../lib/pgp-mime');

describe('pgp-mime extractMimeEntity', () => {
    it('splits simple text/plain message', () => {
        const raw = Buffer.from(
            'From: a@b.com\r\n' +
            'To: c@d.com\r\n' +
            'Subject: Test\r\n' +
            'Content-Type: text/plain; charset=utf-8\r\n' +
            '\r\n' +
            'Hello world\r\n'
        );

        const { transportHeaders, mimeEntity } = pgpMime.extractMimeEntity(raw);

        assert.ok(transportHeaders.includes('From: a@b.com'));
        assert.ok(transportHeaders.includes('To: c@d.com'));
        assert.ok(transportHeaders.includes('Subject: Test'));
        assert.ok(!transportHeaders.includes('Content-Type'));

        const entity = mimeEntity.toString('utf-8');
        assert.ok(entity.includes('Content-Type: text/plain'));
        assert.ok(entity.includes('Hello world'));
    });

    it('handles multipart message with Content-Transfer-Encoding', () => {
        const raw = Buffer.from(
            'From: a@b.com\r\n' +
            'Subject: Multi\r\n' +
            'Content-Type: multipart/mixed; boundary="abc"\r\n' +
            'Content-Transfer-Encoding: 7bit\r\n' +
            'MIME-Version: 1.0\r\n' +
            '\r\n' +
            '--abc\r\n' +
            'Content-Type: text/plain\r\n' +
            '\r\n' +
            'body\r\n' +
            '--abc--\r\n'
        );

        const { transportHeaders, mimeEntity } = pgpMime.extractMimeEntity(raw);

        assert.ok(!transportHeaders.includes('Content-Type'));
        assert.ok(!transportHeaders.includes('MIME-Version'));
        assert.ok(transportHeaders.includes('From: a@b.com'));

        const entity = mimeEntity.toString('utf-8');
        assert.ok(entity.includes('Content-Type: multipart/mixed'));
        assert.ok(entity.includes('--abc'));
    });

    it('preserves X- headers as transport headers', () => {
        const raw = Buffer.from(
            'From: a@b.com\r\n' +
            'X-Anon-Forward: true\r\n' +
            'Content-Type: text/plain\r\n' +
            '\r\n' +
            'body\r\n'
        );

        const { transportHeaders } = pgpMime.extractMimeEntity(raw);
        assert.ok(transportHeaders.includes('X-Anon-Forward: true'));
    });

    it('handles folded (continuation) headers', () => {
        const raw = Buffer.from(
            'From: a@b.com\r\n' +
            'Subject: A very long\r\n' +
            ' subject line\r\n' +
            'Content-Type: text/plain\r\n' +
            '\r\n' +
            'body\r\n'
        );

        const { transportHeaders } = pgpMime.extractMimeEntity(raw);
        assert.ok(transportHeaders.includes('Subject: A very long\r\n subject line'));
    });

    it('throws on missing header/body separator', () => {
        assert.throws(
            () => pgpMime.extractMimeEntity(Buffer.from('no separator here')),
            /Could not find end of headers/
        );
    });
});

describe('pgp-mime buildPgpMimeMessage', () => {
    const fakeArmor = '-----BEGIN PGP MESSAGE-----\r\nbase64data\r\n-----END PGP MESSAGE-----';

    it('produces valid multipart/encrypted Content-Type', () => {
        const msg = pgpMime.buildPgpMimeMessage('From: a@b.com\r\nSubject: Test', fakeArmor);

        assert.ok(msg.includes('Content-Type: multipart/encrypted'));
        assert.ok(msg.includes('protocol="application/pgp-encrypted"'));
        assert.ok(msg.includes('MIME-Version: 1.0'));
    });

    it('includes PGP version identification part', () => {
        const msg = pgpMime.buildPgpMimeMessage('From: a@b.com', fakeArmor);

        assert.ok(msg.includes('Content-Type: application/pgp-encrypted'));
        assert.ok(msg.includes('Version: 1'));
    });

    it('includes encrypted armor in second part', () => {
        const msg = pgpMime.buildPgpMimeMessage('From: a@b.com', fakeArmor);

        assert.ok(msg.includes('Content-Type: application/octet-stream'));
        assert.ok(msg.includes(fakeArmor));
    });

    it('preserves transport headers', () => {
        const headers = 'From: a@b.com\r\nTo: c@d.com\r\nSubject: Hello';
        const msg = pgpMime.buildPgpMimeMessage(headers, fakeArmor);

        assert.ok(msg.startsWith('From: a@b.com'));
        assert.ok(msg.includes('To: c@d.com'));
        assert.ok(msg.includes('Subject: Hello'));
    });

    it('uses unique boundary that does not appear in armor', () => {
        const msg = pgpMime.buildPgpMimeMessage('From: a@b.com', fakeArmor);

        const match = msg.match(/boundary="([^"]+)"/);
        assert.ok(match, 'boundary found in Content-Type');
        assert.ok(!fakeArmor.includes(match[1]), 'boundary does not collide with armor');
    });
});

describe('extractMimeEntity header placement', () => {
    const { extractMimeEntity } = require('../../lib/pgp-mime');

    it('keeps envelope headers outside and encrypts every other header', () => {
        const raw = Buffer.from(
            'From: a@b.com\r\nSubject: s\r\nOrganization: ACME\r\nUser-Agent: Mailer 1.0\r\n' +
            'MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n'
        );
        const { transportHeaders, mimeEntity } = extractMimeEntity(raw);
        assert.equal(transportHeaders, 'From: a@b.com\r\nSubject: s');
        assert.equal(
            mimeEntity.toString(),
            'Organization: ACME\r\nUser-Agent: Mailer 1.0\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n'
        );
    });
});

describe('pgp-mime protectHeaders', () => {
    const outerBlock = [
        'Received: from mx.shop.example by mx.anon.li',
        'From: "Shop" <news@shop.example>',
        'To: shop@anon.li',
        'Subject: Your order #4411',
        '\tships today',
        'Date: Thu, 1 Jan 2026 09:00:00 +0000',
        'Message-ID: <m1@shop.example>',
        'X-Privacy: Tracking-Removed',
        'Reply-To: tok@reply.anon.li',
    ].join('\r\n');
    const entity = Buffer.from('Content-Type: text/plain; charset=utf-8\r\n\r\nbody line\r\n', 'latin1');

    const splitEntity = (buf) => {
        const text = buf.toString('latin1');
        const eoh = text.indexOf('\r\n\r\n');
        return { headers: text.slice(0, eoh), body: text.slice(eoh + 4) };
    };

    it('obscures the outer Subject and keeps every other outer header as it was', () => {
        const { transportHeaders } = pgpMime.protectHeaders(outerBlock, entity);
        const lines = transportHeaders.split('\r\n');

        assert.ok(lines.includes('Subject: [...]'));
        assert.ok(!transportHeaders.includes('4411'), 'no part of the real subject stays outside');
        assert.ok(!transportHeaders.includes('ships today'), 'folded continuation removed too');
        for (const kept of ['Received: from mx.shop.example by mx.anon.li', 'From: "Shop" <news@shop.example>',
            'To: shop@anon.li', 'Message-ID: <m1@shop.example>', 'X-Privacy: Tracking-Removed',
            'Reply-To: tok@reply.anon.li', 'Date: Thu, 1 Jan 2026 09:00:00 +0000']) {
            assert.ok(lines.includes(kept), kept);
        }
        assert.equal(lines.filter(l => /^subject/i.test(l)).length, 1);
    });

    it('also replaces the obsolete "Subject :" form and duplicates', () => {
        const block = 'From: a@b.example\r\nSubject : one\r\nsubject: two';
        const { transportHeaders } = pgpMime.protectHeaders(block, entity);
        assert.equal(transportHeaders, 'From: a@b.example\r\nSubject: [...]');
    });

    it('puts the real headers, the hp markers and HP-Outer records inside', () => {
        const { mimeEntity } = pgpMime.protectHeaders(outerBlock, entity);
        const { headers } = splitEntity(mimeEntity);
        const lines = headers.split('\r\n');

        assert.ok(headers.includes('Subject: Your order #4411\r\n\tships today'), 'real subject, folding intact');
        assert.ok(lines.includes('From: "Shop" <news@shop.example>'));
        assert.ok(lines.includes('Reply-To: tok@reply.anon.li'));
        assert.ok(lines.includes('Message-ID: <m1@shop.example>'));
        assert.match(headers, /^Content-Type: multipart\/mixed; boundary="hp-[0-9a-f-]+"; hp="cipher"; protected-headers="v1"$/m);

        const hpOuter = lines.filter(l => l.startsWith('HP-Outer: '));
        assert.deepEqual(hpOuter, [
            'HP-Outer: From: "Shop" <news@shop.example>',
            'HP-Outer: To: shop@anon.li',
            'HP-Outer: Date: Thu, 1 Jan 2026 09:00:00 +0000',
            'HP-Outer: Message-ID: <m1@shop.example>',
            'HP-Outer: Reply-To: tok@reply.anon.li',
            'HP-Outer: Subject: [...]',
        ]);
        assert.ok(!headers.includes('Received:'), 'trace headers stay outside only');
        assert.ok(!headers.includes('X-Privacy'), 'X- headers stay outside only');
    });

    it('wraps the original entity unchanged as the only part', () => {
        const { mimeEntity } = pgpMime.protectHeaders(outerBlock, entity);
        const { headers, body } = splitEntity(mimeEntity);
        const boundary = /boundary="([^"]+)"/.exec(headers)[1];

        assert.equal(body, `--${boundary}\r\n${entity.toString('latin1')}\r\n--${boundary}--\r\n`);
    });

    it('keeps 8-bit header and body bytes', () => {
        const block = Buffer.from('From: a@b.example\r\nSubject: café', 'latin1').toString('latin1');
        const body = Buffer.from([0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x54, 0x79, 0x70, 0x65, 0x3a, 0x20,
            0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x0d, 0x0a, 0x0d, 0x0a, 0xe9, 0x0d, 0x0a]);
        const { mimeEntity } = pgpMime.protectHeaders(block, body);

        assert.ok(mimeEntity.includes(Buffer.from([0x63, 0x61, 0x66, 0xe9])), 'subject byte kept');
        assert.ok(mimeEntity.includes(body), 'entity bytes kept');
    });

    it('adds no Subject when the message has none', () => {
        const { transportHeaders, mimeEntity } = pgpMime.protectHeaders('From: a@b.example', entity);
        assert.equal(transportHeaders, 'From: a@b.example');
        assert.ok(!mimeEntity.toString('latin1').includes('Subject'));
        assert.ok(mimeEntity.toString('latin1').includes('HP-Outer: From: a@b.example'));
    });

    it('keeps To and Cc display names inside only', () => {
        const block = [
            'From: "GOG.com" <noreply@gog.example>',
            'To: John Doe <shop@anon.li>',
            'Cc: "Doe, Jane" <jane@x.example>, bob@y.example (Bob)',
            'Subject: Your email was changed',
        ].join('\r\n');
        const { transportHeaders, mimeEntity } = pgpMime.protectHeaders(block, entity);
        const outerLines = transportHeaders.split('\r\n');

        assert.ok(outerLines.includes('To: shop@anon.li'));
        assert.ok(outerLines.includes('Cc: jane@x.example, bob@y.example'));
        assert.ok(outerLines.includes('From: "GOG.com" <noreply@gog.example>'), 'the sender keeps its name');
        for (const name of ['John', 'Jane', 'Bob']) assert.ok(!transportHeaders.includes(name), name);

        const { headers } = splitEntity(mimeEntity);
        const innerLines = headers.split('\r\n');
        assert.ok(innerLines.includes('To: John Doe <shop@anon.li>'));
        assert.ok(innerLines.includes('Cc: "Doe, Jane" <jane@x.example>, bob@y.example (Bob)'));
        assert.ok(innerLines.includes('HP-Outer: To: shop@anon.li'));
        assert.ok(innerLines.includes('HP-Outer: Cc: jane@x.example, bob@y.example'));
    });

    it('rewrites every form of recipient field to bare addresses', () => {
        const latin1 = (s) => Buffer.from(s, 'utf8').toString('latin1');
        const cases = [
            ['To: shop@anon.li', 'To: shop@anon.li'],
            ['To: =?UTF-8?B?Sm9obiBEb2U=?= <shop@anon.li>', 'To: shop@anon.li'],
            [latin1('To: Jöhn <shop@anon.li>'), 'To: shop@anon.li'],
            ['To: John\r\n Doe <shop@anon.li>', 'To: shop@anon.li'],
            ['TO : John <shop@anon.li>', 'TO: shop@anon.li'],
            ['To: Name <"john doe"@x.example>', 'To: "john doe"@x.example'],
            ['To: Name <"a\\"b"@x.example>', 'To: "a\\"b"@x.example'],
            ['To: Family: Mum <mum@x.example>, dad@x.example;', 'To: mum@x.example, dad@x.example'],
            ['To: undisclosed-recipients:;', 'To: undisclosed-recipients:;'],
            ['To: John Doe', 'To: undisclosed-recipients:;'],
            ['To: John <<shop@anon.li', 'To: undisclosed-recipients:;'],
            ['To:', 'To: undisclosed-recipients:;'],
        ];
        for (const [input, expected] of cases) {
            assert.equal(pgpMime.protectHeaders(input, entity).transportHeaders, expected, input);
        }
    });

    it('folds a long recipient list', () => {
        const addresses = Array.from({ length: 12 }, (_, i) => `person${i}@example.org`);
        const block = `Cc: ${addresses.map((a, i) => `Person Number ${i} <${a}>`).join(', ')}`;
        const { transportHeaders } = pgpMime.protectHeaders(block, entity);
        const lines = transportHeaders.split('\r\n');

        assert.ok(lines.length > 1);
        assert.ok(lines.every(l => l.length <= 78), 'every line within 78 characters');
        assert.ok(lines.slice(1).every(l => l.startsWith(' ')), 'continuation lines start with a space');
        assert.equal(transportHeaders.replace(/\r\n/g, ''), `Cc: ${addresses.join(', ')}`);
    });
});
