<?php

declare(strict_types=1);

/*
 * A package installed from git is not run through Composer, so nothing autoloads its classes;
 * the extension and `pig vless` both register the loader for the package's own namespace, once.
 */
if (!defined('PIG_VLESS_AUTOLOAD')) {
    define('PIG_VLESS_AUTOLOAD', true);

    spl_autoload_register(static function (string $class): void {
        if (str_starts_with($class, 'PigVless\\')) {
            $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, 9)) . '.php';

            if (is_file($file)) {
                require_once $file;
            }
        }
    });
}
