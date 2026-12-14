<?php

declare(strict_types=1);

use Pig\Async\Async;
use Pig\Async\Loop;
use Pig\CodingAgent\Cli\CliContext;
use Pig\CodingAgent\Cli\Daemon;
use Pig\CodingAgent\Config as PigConfig;
use Pig\CodingAgent\Settings;
use Pig\Tui\Style;
use PigVless\Config;

/*
 * `pig vless start [-d] [--host H] [--port N] | stop | restart | status | keygen` — the inbound without a session, for a
 * server that should keep the port open with nobody logged in. pig runs this file for `pig vless`
 * because `composer.json` declares it (`extra.pig.cli`).
 *
 * `start` stays in the foreground until Ctrl+C or SIGTERM; `start -d` is the same command in the
 * background (`CliContext::daemon()`: `~/.pig/agent/vless.pid` and `vless.log`), as `pig web start
 * -d` is. The package settings in `vless.json` are shared with `/vless`, with the user's `vless`
 * block in `settings.json` as a legacy fallback. A daemon does not read project settings.
 *
 * `--host` / `--port` are this run's, as `pig web start`'s are (`Daemon::hostAndPort()`), and are
 * not written to `vless.listen`: the daemon keeps them in its pid file, so `status` and `restart`
 * know where it listens, and `restart --port N` moves it.
 */
require_once dirname(__DIR__) . '/src/autoload.php';

return static function (array $args, CliContext $cli): int {
    $usage = 'Usage: pig vless start [-d] [--host H] [--port N] | stop | restart [--host H] [--port N] | status | keygen';
    $action = $args[0] ?? 'status';
    $options = array_slice($args, 1);
    $background = in_array('-d', $args, true) || in_array('--daemon', $args, true);
    $daemon = $cli->daemon();
    $config = new Config($cli->home ?? PigConfig::home());
    $settings = static fn (): Settings => Settings::load($cli->cwd, $cli->home, projectTrusted: false);
    $fail = static function (string $message): int {
        fwrite(STDERR, Style::red("Error: {$message}\n"));

        return 1;
    };

    $stop = static function () use ($daemon, $fail): ?int {
        try {
            $pid = $daemon->stop();
        } catch (RuntimeException $e) {
            return $fail($e->getMessage());
        }

        echo $pid === null ? Style::dim("pig vless is not running.\n") : Style::green('✔ VLESS stopped') . Style::dim(" (pid {$pid})") . "\n";

        return null;
    };

    /** @param list<string> $options */
    $start = static function (bool $background, array $options) use ($cli, $daemon, $config, $settings, $fail): int {
        // The daemon is this same command exec'd, and its pid file — written before the exec — names
        // this very process: that one is not a second copy.
        if (($pid = $daemon->runningPid()) !== null && $pid !== getmypid()) {
            return $fail("pig vless is already running (pid {$pid}). `pig vless stop` first, or `pig vless restart`.");
        }

        try {
            // Read, and anything missing written back, before the fork: the daemon's first words
            // go to its log, and a link nobody sees is no use.
            $settingsNow = $settings();
            [$host, $port] = $config->address($settingsNow);
            [$host, $port, $problem] = Daemon::hostAndPort($options, $host, $port);

            if ($problem !== null) {
                return $fail($problem);
            }

            $server = $config->server($settingsNow, $host, $port);
        } catch (Throwable $e) {
            return $fail("bad configuration: {$e->getMessage()}");
        }

        if ($background) {
            try {
                // The address said, not the options: the exec'd copy reads the settings again, and
                // what this one settled on is what it must open.
                $pid = $daemon->start([$cli->binary, $cli->name, 'start', '--host', $server->host, '--port', (string) $server->port], [$server->host, (string) $server->port]);
            } catch (RuntimeException $e) {
                return $fail($e->getMessage());
            }

            echo Style::green('✔ VLESS started in the background') . Style::dim(" (pid {$pid}) on {$server->host}:{$server->port}, " . Config::mode($server)) . "\n";
            echo Style::dim("  log: {$daemon->logFile()}\n  stop: pig vless stop\n");
            echo 'Link for the phone: ' . Config::shareLink($server) . "\n";

            return 0;
        }

        return (int) Async::run(static function () use ($server): int {
            try {
                $server->start();
            } catch (Throwable $e) {
                fwrite(STDERR, Style::red("Error: VLESS could not start: {$e->getMessage()}\n"));

                return 1;
            }

            echo Style::green('✔ VLESS listening') . Style::dim(" on {$server->host}:{$server->port}, " . Config::mode($server)) . "\n";
            echo 'Link for the phone: ' . Config::shareLink($server) . "\n";
            echo Style::dim("Press Ctrl+C to stop.\n");

            // SIGTERM is what `pig vless stop` sends, SIGINT what Ctrl+C does: close the
            // connections and the listener, and let the loop end.
            pcntl_async_signals(true);
            $onSignal = static function () use ($server): void {
                $server->stop();
                Loop::get()->stop();
            };
            pcntl_signal(SIGTERM, $onSignal);
            pcntl_signal(SIGINT, $onSignal);

            Loop::get()->run();
            echo Style::dim("VLESS stopped.\n");

            return 0;
        });
    };

    switch ($action) {
        case 'start':
            return $start($background, $options);

        case 'stop':
            return $stop() ?? 0;

        case 'restart':
            // A restart is a background restart, as `pig web restart` is: nobody types it for a
            // server in the foreground, which has no pid file to stop.
            // Where the running one listens, unless this restart says otherwise: the options read
            // left to right, so the ones typed after these win.
            $running = $daemon->notes();
            if (count($running) >= 2) {
                $options = ['--host', $running[0], '--port', $running[1], ...$options];
            }

            return $stop() ?? $start(true, $options);

        case 'status':
            $pid = $daemon->runningPid();

            // A running daemon's address is the one in its pid file: `start --port N` is not in the
            // settings.
            $running = $daemon->notes();

            try {
                $server = count($running) >= 2 && ctype_digit($running[1])
                    ? $config->server($settings(), $running[0], (int) $running[1])
                    : $config->server($settings());
            } catch (Throwable $e) {
                return $fail("bad configuration: {$e->getMessage()}");
            }

            echo 'pig vless: ' . ($pid !== null
                ? Style::green('running') . Style::dim(" (pid {$pid}, log {$daemon->logFile()})")
                : Style::dim('not running')) . "\n";
            echo Style::dim("  {$server->host}:{$server->port}, " . Config::mode($server)) . "\n";
            echo 'Link for the phone: ' . Config::shareLink($server) . "\n";

            return $pid !== null ? 0 : 3; // LSB's "program is not running", as `pig web status`

        case 'keygen':
            try {
                $pair = $config->keygen($settings());
            } catch (Throwable $e) {
                return $fail("could not save the key: {$e->getMessage()}");
            }
            echo "Generated REALITY X25519 key pair (saved to vless.json):\nPrivateKey: {$pair['privateKey']}\nPublicKey:  {$pair['publicKey']}\n";
            if ($daemon->runningPid() !== null) {
                echo Style::dim("The running daemon still has the old key: `pig vless restart`.\n");
            }

            return 0;

        case 'help':
        case '-h':
        case '--help':
            echo $usage . "\n";

            return 0;

        default:
            fwrite(STDERR, Style::red("Error: unknown command `pig vless {$action}`.\n") . $usage . "\n");

            return 1;
    }
};
