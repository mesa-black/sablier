<?php

declare(strict_types=1);

namespace Sablier\Detector;

use Sablier\Catalogue;
use Sablier\Finding;
use Sablier\Lang;
use Sablier\SourceFile;

/**
 * Cryptography called from Go source.
 *
 * Go names its cryptography by package: `sha256.Sum256`, `ed25519.Verify`,
 * `rsa.SignPSS`. The package is the algorithm, so a call is recognised by its
 * qualified name and needs no reading of the arguments — except an HMAC,
 * whose digest is the constructor passed to it, and AES, whose key size is
 * the length of a byte slice nothing on the line says.
 *
 * Measured need: Stellar, written in Go, came out of its own inventory with
 * seven mentions of a key type and none of the SHA-256, SHAKE256, Ed25519 or
 * ECDSA checks that are the whole of what it does.
 */
final class GoDetector extends PatternDetector
{
    private const array DIGESTS = ['md5', 'sha1', 'sha256', 'sha512', 'sha3'];

    public function supports(SourceFile $file): bool
    {
        return $file->hasExtension('go');
    }

    /**
     * crypto/tls and crypto/x509 decide most of a Go service's cryptography
     * without a call this detector can see: the suites and curves a handshake
     * settles on, the algorithm a certificate is signed with. Only what the
     * code pins by name is reported, and the probe says what is negotiated.
     */
    public function blindSpots(): array
    {
        return [Lang::t('blind.go_tls')];
    }

    protected function rules(): array
    {
        return [
            // A keyed digest before the bare ones, and the bare ones are then
            // dropped on the same line: hmac.New(sha1.New, key) is an HMAC.
            ['/\bhmac\.New\(\s*(md5|sha1|sha256|sha512)\.New\b/', self::CAPTURE_HMAC, Catalogue::PURPOSE_INTEGRITY, ''],
            ['/\bmd5\.(?:Sum|New)\b/', 'md5', Catalogue::PURPOSE_INTEGRITY, ''],
            ['/\bsha1\.(?:Sum|New)\b/', 'sha1', Catalogue::PURPOSE_INTEGRITY, ''],
            ['/\bsha256\.(?:Sum256|Sum224|New224|New)\b/', 'sha256', Catalogue::PURPOSE_INTEGRITY, ''],
            ['/\bsha512\.(?:Sum512_256|Sum512_224|Sum512|Sum384|New512_256|New512_224|New384|New)\b/', 'sha512', Catalogue::PURPOSE_INTEGRITY, ''],
            // crypto/sha3 since Go 1.24, golang.org/x/crypto/sha3 before:
            // SHA-3 and its extendable-output SHAKE share one entry.
            ['/\bsha3\.(?:Sum\w*|New\w*|ShakeSum\w*)\(/', 'sha3', Catalogue::PURPOSE_INTEGRITY, ''],

            ['/\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15\w*)\(/', 'rsa', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(/', 'rsa-sign', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ['/\brsa\.GenerateKey\(/', 'rsa', Catalogue::PURPOSE_CONFIDENTIALITY, 'detail.rsa_keygen'],
            ['/\becdsa\.(?:SignASN1|Sign|VerifyASN1|Verify|GenerateKey)\(/', 'ecdsa', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ['/\bed25519\.(?:Sign|VerifyWithOptions|Verify|GenerateKey|NewKeyFromSeed)\(/', 'ed25519', Catalogue::PURPOSE_AUTHENTICITY, ''],
            ['/\becdh\.(?:X25519|P256|P384|P521)\(\)/', 'ecdh', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(/', 'ecdh', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\bmlkem\.(?:GenerateKey(?:768|1024)|NewEncapsulationKey(?:768|1024)|NewDecapsulationKey(?:768|1024))\(/', 'ml-kem', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\bmldsa(?:44|65|87)?\.(?:GenerateKey\w*|Sign\w*|Verify\w*|NewPublicKey\w*|NewPrivateKey\w*)\(/', 'ml-dsa', Catalogue::PURPOSE_AUTHENTICITY, ''],

            // The key's length is the size of a byte slice, decided somewhere
            // else: AES, but neither 128 nor 256 can be claimed from here.
            ['/\baes\.NewCipher\(/', null, Catalogue::PURPOSE_CONFIDENTIALITY, 'detail.go_aes'],
            ['/\bchacha20poly1305\.NewX?\(/', 'chacha20', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\bdes\.(?:NewTripleDESCipher|NewCipher)\(/', 'des', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\brc4\.NewCipher\(/', 'rc4', Catalogue::PURPOSE_CONFIDENTIALITY, ''],
            ['/\bbcrypt\.(?:GenerateFromPassword|CompareHashAndPassword)\(/', 'bcrypt', Catalogue::PURPOSE_INTEGRITY, ''],
            ['/\bargon2\.(?:IDKey|Key)\(/', 'argon2', Catalogue::PURPOSE_INTEGRITY, ''],

            // What a TLS configuration pins by name: a floor below 1.2, and the
            // hybrid groups, which a service can ask for explicitly.
            ['/\btls\.Version(?:SSL30|TLS10|TLS11)\b/', 'tls-obsolete', Catalogue::PURPOSE_CONFIDENTIALITY, 'detail.go_tls_floor'],
            ['/\btls\.(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/', 'ml-kem', Catalogue::PURPOSE_CONFIDENTIALITY, ''],

            // The JWT libraries name their methods; the strings are the same as
            // anywhere else.
            ['/\bjwt\.SigningMethod(?:RS|PS)(?:256|384|512)\b/', 'rsa-sign', Catalogue::PURPOSE_AUTHENTICITY, 'detail.jwt'],
            ['/\bjwt\.SigningMethodES(?:256|384|512)\b/', 'ecdsa', Catalogue::PURPOSE_AUTHENTICITY, 'detail.jwt'],
            ['/\bjwt\.SigningMethodEdDSA\b/', 'ed25519', Catalogue::PURPOSE_AUTHENTICITY, 'detail.jwt'],
        ];
    }

    protected function finding(SourceFile $file, int $offset, ?string $algorithm, string $purpose, string $detail): ?Finding
    {
        $finding = parent::finding($file, $offset, $algorithm, $purpose, $detail);
        if ($finding === null || !\in_array($algorithm, self::DIGESTS, true)) {
            return $finding;
        }

        // The digest an HMAC is built on, already reported as the HMAC.
        if (preg_match('/\bhmac\.New\(/', $file->lineTextAt($offset)) === 1) {
            return null;
        }

        // A digest in a test computes the value the test expects: it protects
        // nothing, the same rule PHP's digests get.
        return $file->isTestCode()
            ? new Finding($finding->algorithm, $finding->purpose, $finding->file, $finding->line,
                $finding->evidence, $finding->confidence, true, $finding->detail)
            : $finding;
    }
}
