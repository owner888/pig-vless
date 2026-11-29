<?php

declare(strict_types=1);

namespace PigVless;

use Pig\CodingAgent\Settings;

/**
 * The `vless` settings as a server — one reading for `/vless` in a session and `pig vless` on the
 * command line, so a phone's link is the same whichever of the two opened the port.
 *
 * What is missing is made once and written back (`vless.listen`, `vless.uuid`, and with
 * `vless.reality` its key pair and a short id), so the link stays valid across restarts.
 */
final class Config
{
    public const string DEFAULT_LISTEN = '0.0.0.0:10086';

    /**
     * The server the settings describe, not yet listening. `$host` and `$port`, when given, are
     * this run's (`pig vless start --port N`) and are not written back: `vless.listen` stays what
     * `/vless` opens.
     *
     * @throws \Throwable what `VlessServer` refuses (a bad UUID, a REALITY key that is not one, …)
     */
    public static function server(?Settings $settings, ?string $host = null, ?int $port = null): VlessServer
    {
        $config = $settings?->get('vless');
        $config = is_array($config) ? $config : [];

        $listen = $config['listen'] ?? null;

        if (!is_string($listen) || $listen === '') {
            $listen = self::DEFAULT_LISTEN;
            $settings?->set('vless.listen', $listen);
        }

        $uuid = $config['uuid'] ?? null;

        if (!is_string($uuid) || $uuid === '') {
            $bytes = random_bytes(16);
            $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
            $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
            $hex = bin2hex($bytes);
            $uuid = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
            $settings?->set('vless.uuid', $uuid);
        }

        $reality = is_array($config['reality'] ?? null) ? $config['reality'] : null;
        if ($reality !== null && ($reality['enabled'] ?? true) !== false) {
            if (!is_string($reality['privateKey'] ?? null) || trim($reality['privateKey']) === '') {
                $pair = Reality::generateKeyPair();
                $reality['privateKey'] = $pair['privateKey'];
                $reality['publicKey'] = $pair['publicKey'];
                $settings?->set('vless.reality.privateKey', $pair['privateKey']);
                $settings?->set('vless.reality.publicKey', $pair['publicKey']);
            }
            if (!isset($reality['shortIds']) && !isset($reality['shortId'])) {
                $sid = bin2hex(random_bytes(4));
                $reality['shortIds'] = [$sid];
                $settings?->set('vless.reality.shortIds', [$sid]);
            }
        } else {
            $reality = null;
        }

        [$listenHost, $listenPort] = self::listen($listen);
        $wsPath = $config['wsPath'] ?? $config['path'] ?? null;

        return new VlessServer(
            $host ?? $listenHost,
            $port ?? $listenPort,
            $uuid,
            is_string($config['cert'] ?? null) ? $config['cert'] : null,
            is_string($config['key'] ?? null) ? $config['key'] : null,
            is_string($wsPath) ? $wsPath : null,
            $reality,
        );
    }

    /**
     * A fresh REALITY key pair, saved to `vless.reality` with the `dest`, `serverNames` and
     * `shortIds` it needs where those are not set yet.
     *
     * @return array{privateKey: string, publicKey: string}
     */
    public static function keygen(?Settings $settings): array
    {
        $pair = Reality::generateKeyPair();
        $settings?->set('vless.reality.privateKey', $pair['privateKey']);
        $settings?->set('vless.reality.publicKey', $pair['publicKey']);
        if ($settings?->get('vless.reality.dest') === null) {
            $settings?->set('vless.reality.dest', 'www.apple.com:443');
        }
        if ($settings?->get('vless.reality.serverNames') === null) {
            $settings?->set('vless.reality.serverNames', ['www.apple.com']);
        }
        if ($settings?->get('vless.reality.shortIds') === null) {
            $settings?->set('vless.reality.shortIds', [bin2hex(random_bytes(4))]);
        }

        return $pair;
    }

    /**
     * `vless.listen` as a host and a port: `0.0.0.0:10086`, `127.0.0.1` (port 10086).
     *
     * @return array{0: string, 1: int}
     */
    public static function listen(?string $listen): array
    {
        [$host, $port] = str_contains((string) $listen, ':') ? explode(':', (string) $listen, 2) : [$listen ?: '0.0.0.0', '10086'];

        return [$host, ctype_digit($port) ? (int) $port : 10086];
    }

    /** `TCP + REALITY (xtls-rprx-vision)`, `WS /vless + TLS`, `TCP`: what the server speaks. */
    public static function mode(VlessServer $server): string
    {
        return match (true) {
            $server->isReality() => 'TCP + REALITY' . ($server->reality['flow'] !== '' ? " ({$server->reality['flow']})" : ''),
            default => ($server->isWs() ? "WS {$server->wsPath}" : 'TCP') . ($server->isTls() ? ' + TLS' : ''),
        };
    }

    /** The link for the phone, with a placeholder where the server listens on every address. */
    public static function shareLink(VlessServer $server): string
    {
        $where = $server->host === '0.0.0.0' || $server->host === '::' ? '<this machine\'s address>' : $server->host;

        return $server->shareLink($where);
    }
}
