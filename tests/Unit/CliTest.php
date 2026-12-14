<?php

declare(strict_types=1);

namespace PigVless\Test\Unit;

use PHPUnit\Framework\TestCase;
use Pig\CodingAgent\Extensions\Events\SessionStartEvent;
use Pig\CodingAgent\Extensions\ExtensionApi;
use Pig\CodingAgent\Extensions\ExtensionContext;
use Pig\CodingAgent\Settings;
use Pig\CodingAgent\Test\Extensions\NoticingUi;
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

    public function testAPortSaidOnTheCommandLineIsThisRunsAndRestartKeepsItUntilToldOtherwise(): void
    {
        if (!function_exists('posix_setsid')) {
            $this->markTestSkipped('ext-posix');
        }

        $other = self::freePort();
        [$status, $out] = $this->pig('start', '-d', '--port', (string) $other);
        $this->assertSame(0, $status, $out);
        $this->assertStringContainsString("@127.0.0.1:{$other}", $out, 'the link is for the port opened');
        $this->assertTrue($this->listening($other));
        $this->assertFalse($this->listening($this->port), 'not the one in the settings');

        [, $out] = $this->pig('status');
        $this->assertStringContainsString("127.0.0.1:{$other}", $out, "status reads the daemon's address, not the settings'");

        [$status, $out] = $this->pig('restart');
        $this->assertSame(0, $status, $out);
        $this->assertTrue($this->listening($other), 'restart keeps the port it was started with');

        [$status, $out] = $this->pig('restart', '--port=' . $this->port);
        $this->assertSame(0, $status, $out);
        $this->assertTrue($this->listening($this->port), 'and moves when told');
        $this->assertFalse($this->listening($other));

        $settings = json_decode((string) file_get_contents($this->home . '/settings.json'), true);
        $this->assertSame("127.0.0.1:{$this->port}", $settings['vless']['listen'], '`vless.listen` is not rewritten');
    }

    public function testAPortThatIsNotOneIsRefusedByName(): void
    {
        [$status, $out] = $this->pig('start', '--port', '70000');

        $this->assertSame(1, $status);
        $this->assertStringContainsString("--port wants a number from 1 to 65535, not '70000'", $out);
    }

    public function testAnUnknownCommandIsRefusedWithTheUsage(): void
    {
        [$status, $out] = $this->pig('dance');

        $this->assertSame(1, $status);
        $this->assertStringContainsString('unknown command `pig vless dance`', $out);
        $this->assertStringContainsString('Usage: pig vless start [-d] [--host H] [--port N] | stop | restart [--host H] [--port N] | status | keygen', $out);
    }

    public function testTheSettingsOneServerIsReadTheSameWayBothDoorsReadIt(): void
    {
        $server = (new Config($this->home))->server(null);

        $this->assertSame('0.0.0.0', $server->host);
        $this->assertSame(10086, $server->port);
        $this->assertSame('TCP', Config::mode($server));
        $this->assertStringContainsString("@<this machine's address>:10086", Config::shareLink($server));
    }

    public function testSlashCommandSavesAStableIdentityThatTheCliReuses(): void
    {
        $settingsPath = $this->home . '/settings.json';
        $legacy = json_decode((string) file_get_contents($settingsPath), true, flags: JSON_THROW_ON_ERROR);
        unset($legacy['vless']['uuid']);
        $json = json_encode($legacy, JSON_THROW_ON_ERROR);
        file_put_contents($settingsPath, $json);
        $oldHome = getenv('PIG_CODING_AGENT_DIR');
        putenv('PIG_CODING_AGENT_DIR=' . $this->home);
        ExtensionApi::useSettings(Settings::load($this->root, $this->home));
        try {
            $file = dirname(__DIR__, 2) . '/extensions/pig-vless.php';
            $api = new ExtensionApi($this->root, $file);
            (require $file)($api);
            $ui = new NoticingUi();
            $ctx = new ExtensionContext($this->root, ui: $ui, hasUi: true);
            foreach ($api->handlers('session_start') as $handler) {
                $handler(new SessionStartEvent(), $ctx);
            }
            ($api->commands()['vless']->handler)('status', $ctx);
            $savedFile = $this->home . '/vless.json';
            $saved = json_decode((string) file_get_contents($savedFile), true, flags: JSON_THROW_ON_ERROR);
            $link = "vless://{$saved['vless']['uuid']}@127.0.0.1:{$this->port}";
            self::assertStringContainsString($link, implode("\n", $ui->notices));
            self::assertSame(0o600, fileperms($savedFile) & 0o777);

            [$status, $out] = $this->pig('status');
            self::assertSame(3, $status, $out);
            self::assertStringContainsString($link, $out);
            self::assertSame($json, file_get_contents($settingsPath));
        } finally {
            ExtensionApi::useSettings(null);
            putenv($oldHome === false ? 'PIG_CODING_AGENT_DIR' : 'PIG_CODING_AGENT_DIR=' . $oldHome);
        }
    }

    public function testKeygenLeavesLegacySettingsAloneAndReusesSavedRealityKeys(): void
    {
        if (!function_exists('sodium_crypto_box_keypair')) {
            self::markTestSkipped('ext-sodium');
        }

        $path = $this->home . '/settings.json';
        $before = file_get_contents($path);
        [$status, $out] = $this->pig('keygen');
        self::assertSame(0, $status, $out);
        $saved = json_decode((string) file_get_contents($this->home . '/vless.json'), true, flags: JSON_THROW_ON_ERROR);
        $reality = $saved['vless']['reality'];
        [, $out] = $this->pig('status');
        self::assertStringContainsString('pbk=' . $reality['publicKey'], $out);
        self::assertStringContainsString('sid=' . $reality['shortIds'][0], $out);
        self::assertSame($before, file_get_contents($path));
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

    private function listening(?int $port = null): bool
    {
        $port ??= $this->port;
        $errno = 0;
        $errstr = '';
        set_error_handler(static fn (): bool => true);

        try {
            $socket = stream_socket_client("tcp://127.0.0.1:{$port}", $errno, $errstr, 1.0);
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
