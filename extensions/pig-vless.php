<?php

declare(strict_types=1);

use Pig\CodingAgent\Config as PigConfig;
use Pig\CodingAgent\Extensions\ExtensionApi;
use Pig\CodingAgent\Extensions\Events\SessionShutdownEvent;
use Pig\CodingAgent\Extensions\Events\SessionStartEvent;
use Pig\CodingAgent\Extensions\ExtensionContext;
use Pig\CodingAgent\Logger;
use PigVless\Config;
use PigVless\VlessServer;

/*
 * The file is named after the extension because pig names an extension by its file: settings
 * that say `"disabledExtensions": ["pig-vless"]` from the days it was bundled with pig still
 * reach it.
 */
require_once dirname(__DIR__) . '/src/autoload.php';

/**
 * A VLESS inbound beside the agent, so a phone can go through this machine.
 *
 * The default address and a UUID saved to `vless.json` keep the phone's link stable across
 * restarts, but it **listens on nothing until asked**:
 * `/vless start`. `/web`'s shape: `start | stop | restart | status | keygen`, and the bare command
 * is `status`, because a proxy port is not something to open by accident. The session ending stops
 * it.
 *
 *     "vless": {
 *       "listen": "0.0.0.0:10086",      // written on first load
 *       "uuid":   "…",                   // likewise
 *       "cert":   "/path/fullchain.pem", // optional; both set → TLS, else plain
 *       "key":    "/path/privkey.pem",
 *       "wsPath": "/vless",              // optional; when set → WebSocket, else raw TCP
 *       "reality": {                     // optional; when set → REALITY + XTLS Vision
 *         "privateKey": "…",
 *         "publicKey":  "…",
 *         "dest":       "www.apple.com:443",
 *         "serverNames": ["www.apple.com"],
 *         "shortIds":   ["a1b2c3d4"]
 *       }
 *     }
 */
return static function (ExtensionApi $pig): void {
    /** @var VlessServer|null the server as configured, started or not */
    $server = null;
    $running = false;
    $problem = null;
    $config = new Config(PigConfig::home());

    $buildServer = static function () use ($pig, $config, &$server, &$problem): void {
        try {
            $server = $config->server($pig->getSettings());
            $problem = null;
        } catch (Throwable $e) {
            $server = null;
            $problem = $e->getMessage();
            Logger::warning("[vless] bad configuration: {$problem}");
        }
    };

    $pig->on('session_start', static function (SessionStartEvent $event, ExtensionContext $ctx) use ($buildServer): void {
        $buildServer();
    });

    $pig->on('session_shutdown', static function (SessionShutdownEvent $event, ExtensionContext $ctx) use (&$server, &$running): void {
        if ($running) {
            $server?->stop();
            $running = false;
        }
    });

    $pig->registerCommand('vless', [
        'description' => 'VLESS inbound: start | stop | restart | status | keygen',
        'handler' => static function (string $args, ExtensionContext $ctx) use ($pig, $config, $buildServer, &$server, &$running, &$problem): void {
            $say = static function (string $text, string $level = 'info') use ($ctx): void {
                if ($ctx->hasUi) {
                    $ctx->ui->notify($text, $level);
                } else {
                    echo $text, "\n";
                }
            };

            $action = strtolower(trim($args));

            if ($action === '') {
                $action = 'status';
            }

            if ($action === 'keygen') {
                try {
                    $pair = $config->keygen($pig->getSettings());
                } catch (Throwable $e) {
                    $say("VLESS could not save the key: {$e->getMessage()}", 'error');

                    return;
                }
                $wasRunning = $running;
                if ($wasRunning) {
                    $server?->stop();
                    $running = false;
                }
                $buildServer();
                if ($wasRunning && $server !== null) {
                    $server->start();
                    $running = true;
                }
                $say(
                    "Generated REALITY X25519 key pair (saved to vless.json):\n"
                    . "PrivateKey: {$pair['privateKey']}\n"
                    . "PublicKey:  {$pair['publicKey']}",
                    'info',
                );

                return;
            }

            if (!in_array($action, ['start', 'stop', 'restart', 'status'], true)) {
                $say('Usage: /vless start | stop | restart | status | keygen', 'warning');

                return;
            }

            if ($server === null) {
                $say('VLESS cannot run: ' . ($problem ?? 'the session has not started yet'), 'warning');

                return;
            }

            if ($action === 'stop' || $action === 'restart') {
                if ($running) {
                    $server->stop();
                    $running = false;
                    Logger::info('[vless] stopped');
                }

                if ($action === 'stop') {
                    $say('VLESS stopped.');

                    return;
                }
            }

            $mode = Config::mode($server);

            if ($action === 'start' || $action === 'restart') {
                if ($running) {
                    $say("VLESS is already listening on {$server->host}:{$server->port} ({$mode}).");

                    return;
                }

                try {
                    $server->start();
                    $running = true;
                    Logger::info("[vless] listening on {$server->host}:{$server->port} ({$mode})");
                } catch (Throwable $e) {
                    // The likeliest reason the port is taken: `pig vless start -d` holds it. Asked of
                    // pig's `Daemon` only where this pig has one: an older pig has no `pig vless`.
                    $daemonPid = class_exists(\Pig\CodingAgent\Cli\Daemon::class) ? (new \Pig\CodingAgent\Cli\Daemon('vless'))->runningPid() : null;
                    $say("VLESS could not start: {$e->getMessage()}" . ($daemonPid !== null ? " — `pig vless` is running it in the background (pid {$daemonPid}); `pig vless status` shows it." : ''), 'warning');

                    return;
                }
            }

            $say(
                ($running
                    ? "VLESS listening on {$server->host}:{$server->port} ({$mode}), {$server->connections()} socket(s) open."
                    : "VLESS is not listening (configured for {$server->host}:{$server->port}, {$mode}). `/vless start` opens it.")
                . "\nLink for the phone: " . Config::shareLink($server),
                $running ? 'info' : 'warning',
            );
        },
    ]);
};
