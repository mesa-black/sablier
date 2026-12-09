<?php

declare(strict_types=1);

namespace Sablier;

/**
 * Whether a domain requires its mail to arrive encrypted, and whether it
 * refuses mail forged in its name — what the handshake cannot say.
 *
 * The probe reads what each mail server negotiates. That answers "can it
 * encrypt?", not "must it?": between two mail servers, STARTTLS is offered in
 * the clear, and somebody on the path can erase the offer without either side
 * noticing. Only the domain can say "deliver to me encrypted or not at all",
 * with an MTA-STS policy in enforce mode or with DANE records under DNSSEC.
 * Likewise DKIM signs each message, but only DMARC tells the receiving server
 * what to do with one that claims the domain without the signature.
 *
 * All of it is public: DNS records, and one file on an https address the
 * standard fixes. Nothing is sent to the mail servers here; the probe already
 * talks to them.
 */
final class MailPolicy
{
    private const int TYPE_TLSA = 52;

    /** @var \Closure(string): list<string> */
    private readonly \Closure $txt;

    /** @var \Closure(string): ?string */
    private readonly \Closure $https;

    /** @var \Closure(string): ?array{records:int, secure:bool} */
    private readonly \Closure $tlsa;

    /**
     * @param (\Closure(string): list<string>)|null                        $txt   TXT records of a name, replaceable in tests
     * @param (\Closure(string): ?string)|null                             $https body of an https URL with a valid certificate, or null
     * @param (\Closure(string): ?array{records:int, secure:bool})|null    $tlsa  TLSA records of a name and whether the resolver validated them, or null when it could not ask
     */
    public function __construct(private readonly int $timeout = 8, ?\Closure $txt = null, ?\Closure $https = null, ?\Closure $tlsa = null)
    {
        $this->txt = $txt ?? static function (string $name): array {
            $records = [];
            foreach (@dns_get_record($name, \DNS_TXT) ?: [] as $record) {
                // A TXT record longer than 255 bytes comes in pieces; the
                // record is their concatenation, not the first one.
                $pieces = Value::strings($record['entries'] ?? null);
                $records[] = $pieces !== [] ? implode('', $pieces) : Value::string($record['txt'] ?? null);
            }

            return $records;
        };
        $this->https = $https ?? fn (string $url): ?string => $this->fetch($url);
        $this->tlsa = $tlsa ?? fn (string $name): ?array => $this->lookupTlsa($name);
    }

    /**
     * @param list<string> $mx the domain's mail servers, as Probe::expand() found them
     *
     * @return array{findings: list<Finding>, facts: array<string, string>, notes: list<string>}
     */
    public function run(string $domain, array $mx): array
    {
        $domain = strtolower(rtrim($domain, '.'));
        $label = "mx://$domain";
        $facts = [Lang::t('probe.fact.service') => Lang::t('probe.mail.service')];
        $findings = [];
        $notes = [];

        // --- DMARC: what happens to a message forged in the domain's name ----
        $dmarc = array_values(array_filter(($this->txt)("_dmarc.$domain"), static fn (string $r): bool => preg_match('/^\s*v\s*=\s*DMARC1\s*(;|$)/i', $r) === 1));
        $tags = \count($dmarc) === 1 ? self::tags($dmarc[0]) : [];
        $policy = strtolower($tags['p'] ?? '');
        $facts['DMARC'] = match (true) {
            $dmarc === [] => Lang::t('probe.mail.absent'),
            \count($dmarc) > 1 => Lang::t('probe.mail.dmarc.several', \count($dmarc)),
            default => 'p='.($policy !== '' ? $policy : '?'),
        };
        // RFC 7489 6.6.3: several records, and the receiver applies none.
        $spoofable = match (true) {
            $dmarc === [] => 'probe.mail.detail.dmarc_absent',
            \count($dmarc) > 1 => 'probe.mail.detail.dmarc_several',
            !\in_array($policy, ['quarantine', 'reject'], true) => 'probe.mail.detail.dmarc_none',
            default => null,
        };
        if ($spoofable !== null) {
            $findings[] = new Finding(
                algorithm: 'mail-spoofable',
                purpose: Catalogue::PURPOSE_AUTHENTICITY,
                file: $label,
                line: 0,
                // What DNS said, untranslated: the fingerprint is hashed from it.
                evidence: 'dmarc · '.($dmarc === [] ? 'none' : (\count($dmarc) > 1 ? \count($dmarc).' records' : 'p='.$policy)),
                detail: Lang::t($spoofable),
            );
        } elseif ($policy === 'quarantine') {
            $notes[] = Lang::t('probe.mail.note.quarantine');
        }
        // RFC 7489 7.1: reports sent to another domain arrive only if that
        // domain publishes that it accepts them.
        foreach (self::reportDomains($tags['rua'] ?? '') as $target) {
            if (!self::sameOrganisation($domain, $target)
                && array_filter(($this->txt)("$domain._report._dmarc.$target"), static fn (string $r): bool => preg_match('/^\s*v\s*=\s*DMARC1/i', $r) === 1) === []) {
                $notes[] = Lang::t('probe.mail.note.rua_unauthorised', $target, "$domain._report._dmarc.$target");
            }
        }

        // A domain that receives no mail has nothing to require of it. DMARC
        // above still matters: a domain that sends nothing can be forged too.
        if ($mx === []) {
            return ['findings' => $findings, 'facts' => $facts, 'notes' => $notes];
        }

        // --- MTA-STS: the policy, announced in DNS, served over https --------
        $announced = array_values(array_filter(($this->txt)("_mta-sts.$domain"), static fn (string $r): bool => preg_match('/^\s*v\s*=\s*STSv1\s*(;|$)/i', $r) === 1));
        $sts = null;
        if ($announced !== []) {
            $body = ($this->https)("https://mta-sts.$domain/.well-known/mta-sts.txt");
            $sts = $body === null ? null : self::stsPolicy($body);
            if ($sts === null) {
                $notes[] = Lang::t('probe.mail.note.sts_unreadable', "https://mta-sts.$domain/.well-known/mta-sts.txt");
            }
        }
        $mode = $sts['mode'] ?? 'none';
        $facts['MTA-STS'] = $announced === [] ? Lang::t('probe.mail.absent') : ($sts === null ? Lang::t('probe.mail.sts.unreadable') : $mode);
        if ($sts !== null && $mode !== 'none') {
            $uncovered = array_values(array_filter($mx, static fn (string $host): bool => !self::stsCovers($sts['mx'], $host)));
            if ($uncovered !== []) {
                $notes[] = Lang::t($mode === 'enforce' ? 'probe.mail.note.sts_refuses' : 'probe.mail.note.sts_would_refuse', implode(', ', $uncovered));
            }
        }

        // --- TLS-RPT: where a sender says it failed to deliver encrypted -----
        $rpt = array_filter(($this->txt)("_smtp._tls.$domain"), static fn (string $r): bool => preg_match('/^\s*v\s*=\s*TLSRPTv1\s*(;|$)/i', $r) === 1);
        $facts['TLS-RPT'] = $rpt === [] ? Lang::t('probe.mail.absent') : Lang::t('probe.mail.present');
        if ($rpt === [] && $mode !== 'none') {
            $notes[] = Lang::t('probe.mail.note.no_tlsrpt');
        }

        // --- DANE: the server's key pinned in a signed zone ------------------
        // Only a validated answer counts: a sender that applies DANE ignores
        // TLSA records the resolver could not authenticate.
        $pinned = 0;
        $asked = 0;
        foreach ($mx as $host) {
            $answer = ($this->tlsa)("_25._tcp.$host");
            if ($answer === null) {
                continue;
            }
            ++$asked;
            if ($answer['records'] > 0 && $answer['secure']) {
                ++$pinned;
            } elseif ($answer['records'] > 0) {
                $notes[] = Lang::t('probe.mail.note.dane_unsigned', $host);
            }
        }
        $facts['DANE'] = $asked === 0 ? Lang::t('probe.unknown') : Lang::t('probe.mail.dane.pinned', $pinned, \count($mx));
        if ($asked < \count($mx)) {
            $notes[] = Lang::t('probe.mail.note.dane_unasked');
        }

        if ($mode !== 'enforce' && $pinned < \count($mx)) {
            $findings[] = new Finding(
                algorithm: 'mail-tls-optional',
                purpose: Catalogue::PURPOSE_CONFIDENTIALITY,
                file: $label,
                line: 0,
                evidence: 'mta-sts · '.($announced === [] ? 'none' : $mode).' · dane · '.$pinned.'/'.\count($mx),
                detail: Lang::t($mode === 'testing' ? 'probe.mail.detail.sts_testing' : 'probe.mail.detail.tls_optional'),
            );
        }

        return ['findings' => $findings, 'facts' => $facts, 'notes' => $notes];
    }

    /** @return array<string, string> "v=DMARC1; p=reject" -> ['v' => 'DMARC1', 'p' => 'reject'] */
    private static function tags(string $record): array
    {
        $tags = [];
        foreach (explode(';', $record) as $pair) {
            $parts = explode('=', $pair, 2);
            if (\count($parts) === 2) {
                $tags[strtolower(trim($parts[0]))] = trim($parts[1]);
            }
        }

        return $tags;
    }

    /** @return list<string> the domains of the mailto: addresses in a rua tag */
    private static function reportDomains(string $rua): array
    {
        $domains = [];
        foreach (explode(',', $rua) as $uri) {
            // "mailto:a@b.example!10m": the size limit is not part of the address.
            if (preg_match('/^\s*mailto:[^@\s]+@([^!\s]+)/i', $uri, $m) === 1) {
                $domains[] = strtolower(rtrim($m[1], '.'));
            }
        }

        return array_values(array_unique($domains));
    }

    /**
     * Close enough to RFC 7489's organisational domain without the Public
     * Suffix List: one name under the other. labs.example.org reporting to
     * example.org needs no authorisation; example.org reporting to example.net
     * does. A false "different" only adds a note, never a finding.
     */
    private static function sameOrganisation(string $a, string $b): bool
    {
        return $a === $b || str_ends_with($a, ".$b") || str_ends_with($b, ".$a");
    }

    /**
     * RFC 8461 3.2: "key: value" lines, CRLF or LF, mode and at least one mx.
     *
     * @return array{mode:string, mx:list<string>}|null
     */
    private static function stsPolicy(string $body): ?array
    {
        $version = null;
        $mode = null;
        $mx = [];
        foreach (preg_split('/\r?\n/', $body) ?: [] as $line) {
            $parts = explode(':', $line, 2);
            if (\count($parts) !== 2) {
                continue;
            }
            $value = trim($parts[1]);
            match (strtolower(trim($parts[0]))) {
                'version' => $version = $value,
                'mode' => $mode = strtolower($value),
                'mx' => $mx[] = strtolower(rtrim($value, '.')),
                default => null,
            };
        }

        if ($version !== 'STSv1' || !\in_array($mode, ['enforce', 'testing', 'none'], true) || ($mode !== 'none' && $mx === [])) {
            return null;
        }

        return ['mode' => $mode, 'mx' => $mx];
    }

    /**
     * RFC 8461 4.1: a pattern is a name, or "*." and a name that stands for
     * exactly one label more.
     *
     * @param list<string> $patterns
     */
    private static function stsCovers(array $patterns, string $host): bool
    {
        $host = strtolower(rtrim($host, '.'));
        foreach ($patterns as $pattern) {
            if ($pattern === $host) {
                return true;
            }
            if (str_starts_with($pattern, '*.') && substr($host, (int) strpos($host, '.') + 1) === substr($pattern, 2) && str_contains($host, '.')) {
                return true;
            }
        }

        return false;
    }

    /** The policy file, only over a certificate that verifies: RFC 8461 3.3 asks no less. */
    private function fetch(string $url): ?string
    {
        $context = stream_context_create([
            'http' => ['timeout' => $this->timeout, 'follow_location' => 0, 'ignore_errors' => false],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $body = @file_get_contents($url, false, $context, 0, 65536);

        return \is_string($body) ? $body : null;
    }

    /**
     * TLSA records, which dns_get_record() cannot ask for: one question,
     * written by hand, to the resolver this machine uses — the AD flag in the
     * answer is that resolver's word that it validated DNSSEC (RFC 4035
     * 3.2.3). Null when no resolver is configured or none answers.
     *
     * @return array{records:int, secure:bool}|null
     */
    private function lookupTlsa(string $name): ?array
    {
        $resolver = self::resolver();
        if ($resolver === null) {
            return null;
        }

        $id = random_int(0, 0xFFFF);
        // RD and AD set: recursion, and "tell me whether you validated".
        $query = pack('nnnnnn', $id, 0x0120, 1, 0, 0, 0);
        foreach (explode('.', rtrim($name, '.')) as $label) {
            $query .= \chr(\strlen($label)).$label;
        }
        $query .= "\0".pack('nn', self::TYPE_TLSA, 1);

        $answer = $this->exchange("udp://$resolver:53", $query, false);
        // Truncated (TC): the same question over TCP, length-prefixed.
        if ($answer !== null && \strlen($answer) >= 4 && (\ord($answer[2]) & 0x02) !== 0) {
            $answer = $this->exchange("tcp://$resolver:53", pack('n', \strlen($query)).$query, true);
        }
        $echoed = $answer !== null && \strlen($answer) >= 12 ? unpack('n', $answer) : false;
        if ($answer === null || !\is_array($echoed) || ($echoed[1] ?? null) !== $id) {
            return null;
        }

        $rcode = \ord($answer[3]) & 0x0F;
        // NXDOMAIN is an answer: no record. Anything else but NOERROR is not.
        if ($rcode !== 0 && $rcode !== 3) {
            return null;
        }
        $header = unpack('nid/nflags/nqd/nan', substr($answer, 0, 8));
        if (!\is_array($header)) {
            return null;
        }
        $secure = (Value::int($header['flags'] ?? null) & 0x0020) !== 0;

        $offset = 12;
        for ($i = 0; $i < Value::int($header['qd'] ?? null); ++$i) {
            $offset = self::skipName($answer, $offset) + 4;
        }
        $records = 0;
        for ($i = 0; $i < Value::int($header['an'] ?? null) && $offset > 0 && $offset + 10 <= \strlen($answer); ++$i) {
            $offset = self::skipName($answer, $offset);
            if ($offset < 0 || $offset + 10 > \strlen($answer)) {
                break;
            }
            $rr = unpack('ntype/nclass/Nttl/nlength', substr($answer, $offset, 10));
            if (!\is_array($rr)) {
                break;
            }
            if (Value::int($rr['type'] ?? null) === self::TYPE_TLSA) {
                ++$records;
            }
            $offset += 10 + Value::int($rr['length'] ?? null);
        }

        return ['records' => $records, 'secure' => $secure];
    }

    private function exchange(string $address, string $payload, bool $tcp): ?string
    {
        $stream = @stream_socket_client($address, $errno, $error, $this->timeout);
        if ($stream === false) {
            return null;
        }
        stream_set_timeout($stream, $this->timeout);
        fwrite($stream, $payload);
        if (!$tcp) {
            $answer = fread($stream, 4096);
            fclose($stream);

            return \is_string($answer) && $answer !== '' ? $answer : null;
        }

        $length = fread($stream, 2);
        $size = \is_string($length) && \strlen($length) === 2 ? Value::int(unpack('n', $length)[1] ?? null) : 0;
        $answer = '';
        while (($left = $size - \strlen($answer)) > 0 && !feof($stream)) {
            $chunk = fread($stream, $left);
            if (!\is_string($chunk) || $chunk === '') {
                break;
            }
            $answer .= $chunk;
        }
        fclose($stream);

        return $answer !== '' ? $answer : null;
    }

    /** Past a name in a DNS message, labels or a compression pointer; -1 when it runs off the end. */
    private static function skipName(string $message, int $offset): int
    {
        while ($offset >= 0 && $offset < \strlen($message)) {
            $length = \ord($message[$offset]);
            if ($length === 0) {
                return $offset + 1;
            }
            if (($length & 0xC0) === 0xC0) {
                return $offset + 2;
            }
            $offset += 1 + $length;
        }

        return -1;
    }

    /** The first nameserver of /etc/resolv.conf: the machine's own resolver, never one chosen here. */
    private static function resolver(): ?string
    {
        $conf = @file_get_contents('/etc/resolv.conf');
        if (!\is_string($conf) || preg_match('/^\s*nameserver\s+([0-9.]+)\s*$/m', $conf, $m) !== 1) {
            return null;
        }

        return $m[1];
    }
}
