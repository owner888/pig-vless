<?php

declare(strict_types=1);

namespace PigVless;

use Closure;
use JsonException;
use Pig\CodingAgent\CredentialFile;
use Pig\CodingAgent\FileLock;
use Pig\CodingAgent\Settings;
use RuntimeException;

/**
 * The `vless` settings as a server — one reading for `/vless` in a session and `pig vless` on the
 * command line, so a phone's link is the same whichever of the two opened the port.
 *
 * Legacy settings are read-only. Generated values are saved in the package's own file,
 * shared by the command and the CLI so the link stays valid across restarts.
 */
final class Config
{
    public const string DEFAULT_LISTEN = '0.0.0.0:10086';

    private readonly string $path;

    public function __construct(string $home)
    {
        $this->path = rtrim($home, '/\\') . '/vless.json';
    }

    /**
     * The server the settings describe, not yet listening. `$host` and `$port`, when given, are
     * this run's (`pig vless start --port N`) and are not written back: `vless.listen` stays what
     * `/vless` opens.
     *
     * @throws \Throwable what `VlessServer` refuses (a bad UUID, a REALITY key that is not one, …)
     */
    public function server(?Settings $settings, ?string $host = null, ?int $port = null): VlessServer
    {
        return $this->update($settings, static fn (array $config, array &$saved): VlessServer => self::build($config, $saved, $host, $port));
    }

    private static function build(array $config, array &$saved, ?string $host, ?int $port): VlessServer
    {

        $uuid = $config['uuid'] ?? null;

        if (!is_string($uuid) || $uuid === '') {
            $bytes = random_bytes(16);
            $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
            $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
            $hex = bin2hex($bytes);
            $uuid = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
            $saved['uuid'] = $uuid;
        }

        $reality = is_array($config['reality'] ?? null) ? $config['reality'] : null;
        if ($reality !== null && ($reality['enabled'] ?? true) !== false) {
            if (!is_string($reality['privateKey'] ?? null) || trim($reality['privateKey']) === '') {
                $pair = Reality::generateKeyPair();
                $reality['privateKey'] = $pair['privateKey'];
                $reality['publicKey'] = $pair['publicKey'];
                $saved['reality']['privateKey'] = $pair['privateKey'];
                $saved['reality']['publicKey'] = $pair['publicKey'];
            }
            if (!isset($reality['shortIds']) && !isset($reality['shortId'])) {
                $sid = bin2hex(random_bytes(4));
                $reality['shortIds'] = [$sid];
                $saved['reality']['shortIds'] = [$sid];
            }
        } else {
            $reality = null;
        }

        [$listenHost, $listenPort] = self::addressOf($config);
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
    public function keygen(?Settings $settings): array
    {
        return $this->update($settings, static function (array $config, array &$saved): array {
            $pair = Reality::generateKeyPair();
            $reality = $config['reality'] ?? null;
            $reality = is_array($reality) ? $reality : [];
            $extra = $pair;
            if (!isset($reality['dest'])) {
                $extra['dest'] = 'www.apple.com:443';
            }
            if (!isset($reality['serverNames'])) {
                $extra['serverNames'] = ['www.apple.com'];
            }
            if (!isset($reality['shortIds']) && !isset($reality['shortId'])) {
                $extra['shortIds'] = [bin2hex(random_bytes(4))];
            }
            $saved['reality'] = array_replace(is_array($saved['reality'] ?? null) ? $saved['reality'] : [], $extra);

            return $pair;
        });
    }

    /** @return array{0: string, 1: int} */
    public function address(?Settings $settings): array
    {
        return self::addressOf(self::merge($settings, $this->read()));
    }

    /** @return array{0: string, 1: int} */
    private static function addressOf(array $config): array
    {
        $listen = $config['listen'] ?? null;

        return self::listen(is_string($listen) && $listen !== '' ? $listen : self::DEFAULT_LISTEN);
    }

    /**
     * @template T
     * @param Closure(array<string, mixed>, array<string, mixed>): T $change
     * @return T
     */
    private function update(?Settings $settings, Closure $change): mixed
    {
        return FileLock::hold(FileLock::pathFor($this->path), function () use ($settings, $change): mixed {
            $before = $saved = $this->read();
            $result = $change(self::merge($settings, $saved), $saved);
            if ($saved !== $before) {
                CredentialFile::write($this->path, ['vless' => $saved]);
            }

            return $result;
        });
    }

    /** @return array<string, mixed> */
    private function read(): array
    {
        if (!file_exists($this->path) && !is_link($this->path)) {
            return [];
        }
        $json = file_get_contents($this->path);
        if ($json === false) {
            throw new RuntimeException("Could not read {$this->path}.");
        }
        try {
            $data = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $error) {
            throw new RuntimeException("Invalid JSON in {$this->path}: {$error->getMessage()}", 0, $error);
        }
        if (!is_array($data['vless'] ?? null) || ($data['vless'] !== [] && array_is_list($data['vless']))) {
            throw new RuntimeException("{$this->path} needs a vless settings object.");
        }

        return $data['vless'];
    }

    /**
     * Overlay package settings without merging individual entries in lists.
     * @param array<string, mixed> $saved
     * @return array<string, mixed>
     */
    private static function merge(?Settings $settings, array $saved): array
    {
        $legacy = $settings?->get('vless');
        $legacy = is_array($legacy) ? $legacy : [];
        if (is_array($legacy['reality'] ?? null) && is_array($saved['reality'] ?? null)) {
            $saved['reality'] = array_replace($legacy['reality'], $saved['reality']);
        }

        return array_replace($legacy, $saved);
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
