<?php

declare(strict_types=1);

namespace Sablier\Detector;

use Sablier\Catalogue;
use Sablier\Finding;
use Sablier\Lang;
use Sablier\SourceFile;

/**
 * Cryptography called from JavaScript and TypeScript: WebCrypto in a browser,
 * node:crypto on a server.
 *
 * WebCrypto names its algorithms as strings — `{ name: 'AES-GCM' }`,
 * `importKey('raw', k, 'PBKDF2', …)`, `digest('SHA-256', …)` — so a quoted
 * name is a use, but only where WebCrypto reads it: after `name:`, or inside
 * a call of crypto.subtle on the same line. The same strings are everywhere
 * in data — `"group": "X25519"` in a TLS measurement, a list of curves to
 * label a chart — and the Observatoire's six data files gave 975 findings
 * that way, none of them cryptography. Hash names are only counted where they are the thing being
 * computed (digest(), node's createHash): elsewhere `hash: 'SHA-256'` is a
 * parameter of PBKDF2, HMAC or a signature, already reported as that.
 *
 * Measured need: Capsule encrypts everything it holds with AES-GCM and
 * PBKDF2 in the browser, and its inventory showed two SHA-256 calls in the Go
 * server and none of it.
 */
final class JavaScriptDetector extends PatternDetector
{
    private const array DIGESTS = ['md5', 'sha1', 'sha256', 'sha512'];

    /** A quoted name, with the quote it opened with. */
    private const string Q = '([\'"`])';

    /**
     * Where WebCrypto reads a name: an algorithm object's `name:`, or an
     * argument of a crypto.subtle method on the same line.
     */
    private const string WEBCRYPTO = '(?:\\bname\\s*:\\s*|\\b(?:importKey|generateKey|deriveKey|deriveBits|wrapKey|unwrapKey|encrypt|decrypt|sign|verify)\\s*\\([^\\n]{0,200}?)';

    public function supports(SourceFile $file): bool
    {
        // A minified bundle is somebody else's code, already counted where
        // it came from (the dependencies), and one line long.
        return $file->hasExtension('js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'jsx', 'tsx')
            && !str_ends_with($file->relativePath, '.min.js');
    }

    /**
     * A browser's TLS is the browser's, and an algorithm read from a variable
     * is invisible: only names written in the source are reported.
     */
    public function blindSpots(): array
    {
        return [Lang::t('blind.js')];
    }

    protected function rules(): array
    {
        $q = self::Q;
        $w = self::WEBCRYPTO;

        return [
            // ---- WebCrypto: the names of crypto.subtle
            ["/{$w}{$q}AES-(?:GCM|CBC|CTR|KW)\\1/", null, Catalogue::PURPOSE_CONFIDENTIALITY, 'detail.js_aes'],
            ["/{$w}{$q}PBKDF2\\1/", 'pbkdf2', Catalogue::PURPOSE_INTEGRITY, ''],
            ["/{$w}{$q}RSA-OAEP\\1/", 'rsa', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ["/{$w}{$q}(?:RSA-PSS|RSASSA-PKCS1-v1_5)\\1/", 'rsa-sign', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ["/{$w}{$q}ECDSA\\1/", 'ecdsa', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ["/{$w}{$q}(?:ECDH|X25519)\\1/", 'ecdh', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ["/{$w}{$q}Ed25519\\1/", 'ed25519', Catalogue::PURPOSE_AUTHENTICITY, ''],
            // HMAC names its digest beside it: { name: 'HMAC', hash: 'SHA-1' }.
            ["/{$w}{$q}HMAC\\1[^\\n]{0,80}?hash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?['\"`]SHA-(1|256|384|512)['\"`]/", 'hmac-webcrypto', Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bdigest\\(\\s*{$q}SHA-1\\1/", 'sha1', Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bdigest\\(\\s*{$q}SHA-256\\1/", 'sha256', Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bdigest\\(\\s*{$q}SHA-(?:384|512)\\1/", 'sha512', Catalogue::PURPOSE_INTEGRITY, ''],

            // ---- node:crypto: lower-case names, OpenSSL's spelling
            ["/\\bcreateHash\\(\\s*['\"`](md5|sha1|sha-1|sha256|sha-256|sha384|sha512|sha-512)['\"`]/i", self::CAPTURE, Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bcreateHmac\\(\\s*['\"`](md5|sha1|sha256|sha384|sha512)['\"`]/i", self::CAPTURE_HMAC, Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bcreate(?:Cipheriv|Decipheriv)\\(\\s*['\"`]([a-z0-9-]+)['\"`]/i", self::CAPTURE, Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ["/\\bpbkdf2(?:Sync)?\\(/", 'pbkdf2', Catalogue::PURPOSE_INTEGRITY, ''],
            ["/\\bgenerateKeyPair(?:Sync)?\\(\\s*['\"`]rsa['\"`]/", 'rsa', Catalogue::PURPOSE_CONFIDENTIALITY, 'detail.rsa_keygen'],
            ["/\\bgenerateKeyPair(?:Sync)?\\(\\s*['\"`]ec['\"`]/", 'ecdsa', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ["/\\bgenerateKeyPair(?:Sync)?\\(\\s*['\"`]ed25519['\"`]/", 'ed25519', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ["/\\bgenerateKeyPair(?:Sync)?\\(\\s*['\"`]x25519['\"`]/", 'ecdh', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ["/\\b(?:publicEncrypt|privateDecrypt)\\(/", 'rsa', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
        ];
    }

    protected function finding(SourceFile $file, int $offset, ?string $algorithm, string $purpose, string $detail): ?Finding
    {
        $line = $file->lineTextAt($offset);

        // AES's key size is the `length` of a generateKey beside it, or the
        // byte length of a raw key the line does not show.
        if ($algorithm === null && preg_match('/\blength\s*:\s*(128|192|256)\b/', $line, $m) === 1) {
            $algorithm = $m[1] === '128' ? 'aes-128' : 'aes-256';
            $detail = '';
        }

        // The HMAC rule names its digest in the line it matched.
        if ($algorithm === 'hmac-webcrypto') {
            preg_match('/SHA-(1|256|384|512)/', substr($line, max(0, strpos($line, 'HMAC') ?: 0)), $m);
            $algorithm = match ($m[1] ?? '') {
                '1' => 'hmac-sha1',
                '384', '512' => 'hmac-sha512',
                default => 'hmac-sha256',
            };
        }

        $finding = parent::finding($file, $offset, $algorithm, $purpose, $detail);
        if ($finding === null || !\in_array($algorithm, self::DIGESTS, true)) {
            return $finding;
        }

        // A digest in a test computes the value the test expects.
        return $file->isTestCode()
            ? new Finding($finding->algorithm, $finding->purpose, $finding->file, $finding->line,
                $finding->evidence, $finding->confidence, true, $finding->detail)
            : $finding;
    }
}
