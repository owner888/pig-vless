<?php

declare(strict_types=1);

namespace PigVless\Test\Unit;

use PHPUnit\Framework\TestCase;
use PigVless\Config;
use RuntimeException;

/**
 * `pig vless …` through pig's own `bin/pig`, with this checkout installed as a package in a home
 * of its own: what the developer types on a server, end to end.
 */
final class CliTest extends TestCase
{
    private string $root;
    private string $home;
    private int $port;

    #[\Override]
    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/pig-vless-cli-' . bin2hex(random_bytes(4));
        $this->home = $this->root . '/home';
        mkdir($this->home, 0o700, true);
        $this->port = self::freePort();
        file_put_contents($this->home . '/settings.json', json_encode([
            'packages' => [dirname(__DIR__, 2)],
            'vless' => ['listen' => "127.0.0.1:{$this->port}", 'uuid' => '7a3f1c2e-9b4d-4e6f-8a1b-2c3d4e5f6a7b'],
        ]));
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->pig('stop');
        exec('rm -rf ' . escapeshellarg($this->root));
    }

    public function testStartDaemonListensStatusSeesItAndStopClosesThePort(): void
    {
        if (!function_exists('posix_setsid')) {
            $this->markTestSkipped('ext-posix');
        }

        [$status, $out] = $this->pig('start', '-d');
        $this->assertSame(0, $status, $out);
        $this->assertStringContainsString('VLESS started in the background', $out);
        $this->assertStringContainsString('vless://7a3f1c2e-9b4d-4e6f-8a1b-2c3d4e5f6a7b@127.0.0.1:' . $this->port, $out);
        $this->assertTrue($this->listening(), 'the daemon holds the port');

        [$status, $out] = $this->pig('status');
        $this->assertSame(0, $status, $out);
        $this->assertStringContainsString('running', $out);

        [$status, $out] = $this->pig('start', '-d');
        $this->assertSame(1, $status, 'a second start is refused while the first runs');
        $this->assertStringContainsString('already running', $out);

        [$status, $out] = $this->pig('stop');
        $this->assertSame(0, $status, $out);
        $this->assertStringContainsString('VLESS stopped', $out);
        $this->assertFalse($this->listening(), 'and the port is closed');

        [$status] = $this->pig('status');
        $this->assertSame(3, $status, "LSB's not running");
    }

    public function testAnUnknownCommandIsRefusedWithTheUsage(): void
    {
        [$status, $out] = $this->pig('dance');

        $this->assertSame(1, $status);
        $this->assertStringContainsString('unknown command `pig vless dance`', $out);
        $this->assertStringContainsString('Usage: pig vless start [-d] | stop | restart | status | keygen', $out);
    }

    public function testTheSettingsOneServerIsReadTheSameWayBothDoorsReadIt(): void
    {
        $server = Config::server(null);

        $this->assertSame('0.0.0.0', $server->host);
        $this->assertSame(10086, $server->port);
        $this->assertSame('TCP', Config::mode($server));
        $this->assertStringContainsString("@<this machine's address>:10086", Config::shareLink($server));
    }

    /** @return array{0: int, 1: string} */
    private function pig(string ...$args): array
    {
        $pig = (getenv('PIG_DIR') ?: dirname(__DIR__, 3) . '/pig') . '/bin/pig';
        $command = sprintf(
            'cd %s && PIG_CODING_AGENT_DIR=%s PIG_OFFLINE=1 %s %s vless %s 2>&1',
            escapeshellarg($this->root),
            escapeshellarg($this->home),
            escapeshellarg(PHP_BINARY),
            escapeshellarg($pig),
            implode(' ', array_map(escapeshellarg(...), $args)),
        );
        exec($command, $out, $status);

        return [$status, implode("\n", $out)];
    }

    private function listening(): bool
    {
        $errno = 0;
        $errstr = '';
        set_error_handler(static fn (): bool => true);

        try {
            $socket = stream_socket_client("tcp://127.0.0.1:{$this->port}", $errno, $errstr, 1.0);
        } finally {
            restore_error_handler();
        }

        if ($socket === false) {
            return false;
        }

        fclose($socket);

        return true;
    }

    private static function freePort(): int
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0') ?: throw new RuntimeException('no port');
        $port = (int) substr(strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);

        return $port;
    }
}
