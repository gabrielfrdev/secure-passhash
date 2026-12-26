<?php

declare(strict_types=1);

namespace PassHash\Console;

use PassHash\Hasher;
use PassHash\Exception\HasherException;
use Throwable;

class CLI
{
    public function run(array $argv): void
    {
        try {
            array_shift($argv);
            $isVerbose = array_intersect(['--verbose', '-v'], $argv) !== [];
            $argv = array_values(array_diff($argv, ['--verbose', '-v']));
            $command = $argv[0] ?? null;

            if (!$command || in_array($command, ['help', '--help', '-h'], true)) {
                $this->showHelp();
                exit(0);
            }

            if ($command === 'hash') {
                $this->handleHash($argv);
            } elseif ($command === 'verify') {
                $this->handleVerify($argv);
            } elseif ($command === 'config') {
                $this->handleConfig();
            } else {
                fwrite(STDERR, "\033[1;31mError:\033[0m Unknown command '$command'\n");
                exit(1);
            }
        } catch (HasherException $e) {
            fwrite(STDERR, "\033[1;31mError:\033[0m " . $e->getMessage() . "\n");
            exit(1);
        } catch (Throwable $e) {
            fwrite(STDERR, "\033[1;31mError:\033[0m Something went wrong.\n");

            if ($isVerbose) {
                fwrite(STDERR, "\n\033[1;30mDebug Details:\033[0m\n");
                fwrite(STDERR, "Message: " . $e->getMessage() . "\n");
                fwrite(STDERR, "File: " . $e->getFile() . ":" . $e->getLine() . "\n");
                fwrite(STDERR, "Trace:\n" . $e->getTraceAsString() . "\n");
            } else {
                fwrite(STDERR, "Use --verbose to see technical details.\n");
            }
            exit(1);
        }
    }

    private function handleHash(array $args): void
    {
        if (isset($args[1])) {
            fwrite(STDERR, "\033[1;31mError:\033[0m Do not pass the password as an argument: it would stay in the shell history.\n");
            fwrite(STDERR, "Type it when asked (passhash hash) or read it from a file (passhash hash < password.txt).\n");
            exit(1);
        }

        $password = $this->getPassword();

        if ($password === '') {
            fwrite(STDERR, "Error: Password cannot be empty.\n");
            exit(1);
        }

        $result = Hasher::hash($password);

        echo "\033[1;32m✔\033[0m Hash created.\n\n";
        echo "\033[1mAlgorithm:\033[0m {$result['algorithm']}\n";
        echo "\033[1mHash:\033[0m\n{$result['hash']}\n";
    }

    private function handleVerify(array $args): void
    {
        $hash = $args[1] ?? null;

        if (!$hash) {
            fwrite(STDERR, "Error: Hash argument required.\n");
            fwrite(STDERR, "Usage: passhash verify <hash>\n");
            exit(1);
        }

        if (isset($args[2])) {
            fwrite(STDERR, "\033[1;33mWarning:\033[0m Extra arguments ignored. Ensure you didn't type the password.\n");
        }

        echo "\033[1;34mInfo:\033[0m Please enter the password to verify.\n";
        $password = $this->getPassword("Password: ");

        if (Hasher::verify($password, $hash)) {
            echo "\033[1;32m✔ MATCH\033[0m Password is valid.\n";
            exit(0);
        } else {
            echo "\033[1;31m✖ MISMATCH\033[0m Invalid password.\n";
            exit(1);
        }
    }

    private function handleConfig(): void
    {
        $config = Hasher::config();
        echo "\033[1;36mSettings in use:\033[0m\n\n";
        echo "Algorithm:   {$config['name']}\n";
        foreach ($config['options'] as $key => $val) {
            echo str_pad($key . ":", 15) . $val . "\n";
        }
    }

    private function getPassword(string $prompt = "Enter Password: "): string
    {
        if (!stream_isatty(STDIN)) {
            return rtrim(file_get_contents('php://stdin'), "\r\n");
        }

        echo "\033[1m$prompt\033[0m";

        $password = '';
        if (strtoupper(substr(PHP_OS, 0, 3)) !== 'WIN') {
            $oldStyle = shell_exec('stty -g');
            shell_exec('stty -echo');
            $password = rtrim((string) fgets(STDIN), "\r\n");
            shell_exec("stty $oldStyle");
            echo "\n";
        } else {
            echo "\n\033[1;33mWarning:\033[0m Windows shows what you type here.\n";
            $password = rtrim((string) fgets(STDIN), "\r\n");
        }

        return $password;
    }

    private function showHelp(): void
    {
        $version = 'dev';
        try {
            if (class_exists('\Composer\InstalledVersions')) {
                $version = \Composer\InstalledVersions::getPrettyVersion('gabrielfrdev/secure-passhash') ?? $version;
            }
        } catch (Throwable $e) {
        }

        echo <<<HELP
\033[1;36mPassHash\033[0m $version

\033[1mCommands:\033[0m
  hash        Hash a password
  verify      Check a password against a hash
  config      Show the settings in use

\033[1mOptions:\033[0m
  --verbose, -v  Show error details

\033[1mExamples:\033[0m
  passhash hash
  passhash hash < password.txt
  passhash verify '\$argon2id\$...'

\033[1;30mReplace 'passhash' with './bin/passhash' or 'vendor/bin/passhash' based on your install.\033[0m

HELP;
    }
}
