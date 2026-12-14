<?php

declare(strict_types=1);

namespace Sablier;

/**
 * The declaration as draft-nadaud-crypto-declaration-00 defines it: the
 * decisions of sablier.json, published at /.well-known/crypto-declaration.json,
 * signed in full through JCS (RFC 8785) with Ed25519 and ML-DSA-65, both
 * required, and bound to the domain by a TXT record at _crypto-declaration.
 *
 * Written beside the older format rather than in place of it: sablier.json is
 * what a repository keeps and the reports are checked against; this is what a
 * site publishes about itself. Specifying the older one for the IETF is what
 * showed its endorsement could be re-signed with any key (fixed in 0.20); this
 * one signs every member, requires both signatures, and has a version.
 */
final class CryptoDeclaration
{
    public const string LABEL = 'crypto-declaration/1';
    public const string PATH = '/.well-known/crypto-declaration.json';
    public const string DNS_LABEL = '_crypto-declaration';
    public const int PQ_PUBLIC_BYTES = 1952;

    // The DER header of an ML-DSA-65 SubjectPublicKeyInfo: SEQUENCE, the
    // algorithm identifier (OID 2.16.840.1.101.3.4.3.18) and the BIT STRING
    // that holds the 1952-byte key. The draft carries the raw key; OpenSSL
    // reads a PEM, so the header is put back to verify.
    private const string SPKI_PREFIX = "\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00";

    /**
     * The JSON Canonicalization Scheme (RFC 8785) for the values a declaration
     * holds: objects, arrays, strings, integers, booleans and null. Members
     * sorted by their names as UTF-16 code units — not as UTF-8 bytes, which
     * order an emoji after U+FB33 where JCS puts it before — and strings
     * escaped as ECMAScript does. A float is refused rather than serialised
     * approximately: the declaration has none, and a canonical form that guessed
     * would sign something a second implementation does not reproduce.
     */
    public static function jcs(mixed $value): string
    {
        if (\is_array($value)) {
            if (array_is_list($value)) {
                return '['.implode(',', array_map(self::jcs(...), $value)).']';
            }
            $names = array_map('strval', array_keys($value));
            usort($names, static fn (string $a, string $b): int => strcmp(
                (string) mb_convert_encoding($a, 'UTF-16BE', 'UTF-8'),
                (string) mb_convert_encoding($b, 'UTF-16BE', 'UTF-8'),
            ));
            $members = [];
            foreach ($names as $name) {
                $members[] = self::jcsString($name).':'.self::jcs($value[$name]);
            }

            return '{'.implode(',', $members).'}';
        }
        if (\is_string($value)) {
            return self::jcsString($value);
        }
        if (\is_int($value)) {
            return (string) $value;
        }
        if (\is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if ($value === null) {
            return 'null';
        }

        throw new \InvalidArgumentException('JCS: only objects, arrays, strings, integers, booleans and null are canonicalised here');
    }

    private static function jcsString(string $s): string
    {
        if (!mb_check_encoding($s, 'UTF-8')) {
            throw new \InvalidArgumentException('JCS: a string that is not UTF-8');
        }
        $out = '"';
        $length = \strlen($s);
        for ($i = 0; $i < $length; ++$i) {
            $c = $s[$i];
            $o = \ord($c);
            $out .= match (true) {
                $c === '"' => '\\"',
                $c === '\\' => '\\\\',
                $o === 0x08 => '\\b',
                $o === 0x09 => '\\t',
                $o === 0x0A => '\\n',
                $o === 0x0C => '\\f',
                $o === 0x0D => '\\r',
                $o < 0x20 => \sprintf('\\u%04x', $o),
                default => $c,
            };
        }

        return $out.'"';
    }

    /**
     * The declaration a site publishes, built from the decisions of a
     * sablier.json. Both keys are required: a site declaration signed by half
     * the key set would be the downgrade the draft exists to rule out.
     *
     * @return array<string, mixed>
     */
    public static function fromDeclaration(Declaration $d, string $host): array
    {
        $host = strtolower(trim($host));
        if (preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $host) !== 1) {
            throw new \InvalidArgumentException("not a host name: $host");
        }
        if ($d->signingPublicKey === '' || $d->signingPublicKeyPq === '') {
            throw new \InvalidArgumentException('the declaration names no signing keys, or only one: both are required');
        }

        $by = [];
        $on = '';
        $data = [];
        foreach ($d->domains as $domain) {
            if ($domain['declared_by'] !== '') {
                $by[$domain['declared_by']] = true;
            }
            if ($domain['declared_on'] > $on) {
                $on = $domain['declared_on'];
            }
            $entry = ['name' => $domain['name'], 'lifetime_years' => $domain['lifetime']];
            if ($domain['trust_anchor']) {
                $entry['trust_anchor'] = true;
            }
            if ($domain['hybrid']) {
                $entry['hybrid_required'] = true;
            }
            if ($domain['paths'] !== []) {
                $entry['scope'] = $domain['paths'];
            }
            $note = trim((string) preg_replace('/\s+/', ' ', $domain['note']));
            if ($note !== '') {
                $entry['note'] = $note;
            }
            $data[] = $entry;
        }
        if ($by === [] || preg_match('/^\d{4}-\d{2}-\d{2}$/', $on) !== 1) {
            throw new \InvalidArgumentException('no domain says who declared it and when: declared_by and declared_on are required');
        }

        $source = Declaration::source($d->regime);
        $doc = [
            'version' => 1,
            'host' => $host,
            'declared_by' => implode(', ', array_keys($by)),
            'declared_on' => $on,
            'deadlines' => [
                'deprecation' => $d->deprecationYear,
                'disallowance' => $d->expiryYear,
                'source' => str_starts_with($source, '@') ? Lang::t(substr($source, 1)) : $source,
            ],
            'default_lifetime_years' => $d->defaultLifetime,
            'data' => $data,
            'keys' => [
                'ed25519' => $d->signingPublicKey,
                'ml-dsa-65' => self::rawPqKey($d->signingPublicKeyPq),
            ],
        ];
        if ($d->serviceUntil > 0) {
            $doc['service_until'] = $d->serviceUntil;
        }

        return $doc;
    }

    /** The 1952 bytes of an ML-DSA-65 public key, base64, out of its PEM. */
    public static function rawPqKey(string $pem): string
    {
        $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem), true);
        if ($der === false || \strlen($der) !== \strlen(self::SPKI_PREFIX) + self::PQ_PUBLIC_BYTES
            || !str_starts_with($der, self::SPKI_PREFIX)) {
            throw new \InvalidArgumentException('signing_public_key_pq is not an ML-DSA-65 public key');
        }

        return base64_encode(substr($der, \strlen(self::SPKI_PREFIX)));
    }

    /** The PEM OpenSSL reads, from the raw key the declaration carries. */
    public static function pemPqKey(string $rawBase64): string
    {
        $raw = base64_decode($rawBase64, true);
        if ($raw === false || \strlen($raw) !== self::PQ_PUBLIC_BYTES) {
            return '';
        }

        return "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode(self::SPKI_PREFIX.$raw), 64, "\n")."-----END PUBLIC KEY-----\n";
    }

    /** M: the label, the signing time and the SHA-256 of the canonical form. */
    public static function message(string $canonical, string $signedAt): string
    {
        return self::LABEL."\n".$signedAt."\n".hash('sha256', $canonical, true);
    }

    /**
     * F: the key set's fingerprint, the lowercase hex SHA-256 of JCS(keys).
     *
     * @param array<mixed> $keys
     */
    public static function fingerprint(array $keys): string
    {
        return hash('sha256', self::jcs($keys));
    }

    /** @param array<mixed> $keys */
    public static function txtRecord(array $keys): string
    {
        return 'v=cd1; fp='.self::fingerprint($keys);
    }

    /**
     * The endorsement, signed by both halves of the key set.
     *
     * @param array<string, mixed> $doc
     *
     * @return array<string, mixed>
     */
    public static function sign(array $doc, string $secretKeyBase64, string $pqSecretPem, ?string $signedAt = null): array
    {
        $signedAt ??= gmdate('Y-m-d\TH:i:s\Z');
        $canonical = self::jcs($doc);
        $message = self::message($canonical, $signedAt);

        $secret = base64_decode($secretKeyBase64, true);
        if ($secret === false || \strlen($secret) !== \SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new \InvalidArgumentException('not an Ed25519 secret key');
        }
        if (!hash_equals(base64_encode(sodium_crypto_sign_publickey_from_secretkey($secret)), Value::string(Value::map($doc['keys'] ?? null)['ed25519'] ?? null))) {
            throw new \InvalidArgumentException('this key is not the Ed25519 key the declaration names');
        }
        $pq = MlDsa::sign($message, $pqSecretPem, self::LABEL);
        if ($pq === null) {
            throw new \InvalidArgumentException('no ML-DSA-65 signature: both are required (OpenSSL 3.5 and the .ml-dsa.pem key beside the Ed25519 one)');
        }
        if (self::rawPqKey(MlDsa::publicFrom($pqSecretPem)) !== Value::string(Value::map($doc['keys'] ?? null)['ml-dsa-65'] ?? null)) {
            throw new \InvalidArgumentException('this key is not the ML-DSA-65 key the declaration names');
        }

        return [
            'version' => 1,
            'signed_at' => $signedAt,
            'digest' => hash('sha256', $canonical),
            'signatures' => [
                'ed25519' => base64_encode(sodium_crypto_sign_detached($message, $secret)),
                'ml-dsa-65' => $pq,
            ],
        ];
    }

    /**
     * The verification of the draft's Section 7, but for the DNS lookup, which
     * the caller does: it passes the TXT strings found and whether a validating
     * resolver vouched for them.
     *
     * @param list<string>|null $txt null when the DNS was not asked
     *
     * @return array{outcome: string, reason: string, fingerprint: string}
     */
    public static function verify(string $declarationJson, string $endorsementJson, string $host, ?array $txt, bool $validated): array
    {
        $fail = static fn (string $reason, string $fp = ''): array => ['outcome' => 'invalid', 'reason' => $reason, 'fingerprint' => $fp];

        $doc = json_decode($declarationJson, true);
        $sig = json_decode($endorsementJson, true);
        if (!\is_array($doc) || array_is_list($doc) || !\is_array($sig) || array_is_list($sig)) {
            return $fail('cd.unreadable');
        }
        if (($doc['version'] ?? null) !== 1 || ($sig['version'] ?? null) !== 1) {
            return $fail('cd.version');
        }
        foreach (['host' => 'string', 'declared_by' => 'string', 'declared_on' => 'string', 'deadlines' => 'array', 'default_lifetime_years' => 'integer', 'data' => 'array', 'keys' => 'array'] as $member => $type) {
            if (!\array_key_exists($member, $doc) || \gettype($doc[$member]) !== $type) {
                return $fail('cd.member');
            }
        }
        if ($doc['host'] !== strtolower(trim($host))) {
            return $fail('cd.host');
        }
        $keys = $doc['keys'];
        $ed = base64_decode(Value::string($keys['ed25519'] ?? null), true);
        $pqPem = self::pemPqKey(Value::string($keys['ml-dsa-65'] ?? null));
        if ($ed === false || \strlen($ed) !== \SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $pqPem === '') {
            return $fail('cd.keys');
        }
        $fp = self::fingerprint($keys);

        $signedAt = Value::string($sig['signed_at'] ?? null);
        $signatures = Value::map($sig['signatures'] ?? null);
        $edSig = base64_decode(Value::string($signatures['ed25519'] ?? null), true);
        $pqSig = Value::string($signatures['ml-dsa-65'] ?? null);
        if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $signedAt) !== 1
            || $edSig === false || \strlen($edSig) !== \SODIUM_CRYPTO_SIGN_BYTES
            || base64_decode($pqSig, true) === false || $pqSig === '') {
            return $fail('cd.endorsement', $fp);
        }

        try {
            $message = self::message(self::jcs($doc), $signedAt);
        } catch (\InvalidArgumentException) {
            return $fail('cd.canonical', $fp);
        }
        if (!sodium_crypto_sign_verify_detached($edSig, $message, $ed)) {
            return $fail('cd.ed25519', $fp);
        }
        $held = MlDsa::verify($message, $pqSig, $pqPem, self::LABEL);
        if ($held === false) {
            return $fail('cd.mldsa', $fp);
        }

        $record = self::txtRecord($keys);
        $named = $txt !== null && \in_array($record, array_map(static fn (string $t): string => trim($t), $txt), true);
        $others = $txt !== null && array_filter($txt, static fn (string $t): bool => str_starts_with(trim($t), 'v=cd1;')) !== [];
        if ($validated && $others && !$named) {
            return $fail('cd.dns_other', $fp);
        }
        if ($held === null) {
            return ['outcome' => 'unverified', 'reason' => 'cd.unverified', 'fingerprint' => $fp];
        }
        if ($validated && $named) {
            return ['outcome' => 'valid', 'reason' => 'cd.valid', 'fingerprint' => $fp];
        }

        return ['outcome' => 'valid-unbound', 'reason' => $named ? 'cd.unbound_unvalidated' : 'cd.unbound_absent', 'fingerprint' => $fp];
    }
}
