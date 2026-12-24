# secure-passhash

A small PHP command-line tool and library to hash and verify passwords with Argon2id.

It never takes the password as an argument, because arguments end up in the shell history and in the process list. You type it at a prompt or send it through a pipe.

## Install

Needs PHP 8.1 or newer.

```bash
composer global require gabrielfrdev/secure-passhash
```

## Use it in the terminal

```bash
passhash hash                      # asks for the password
passhash verify '$argon2id$v=19$...'   # asks for the password and compares
passhash config                    # shows the settings in use
```

In a script, read the password from a file or a secret manager:

```bash
passhash hash < password.txt
```

## Use it in code

```php
use PassHash\Hasher;

$hash = Hasher::hash($password)['hash'];

if (Hasher::verify($password, $hash)) {
    // correct password
}
```

`Hasher::hash()` throws `WeakPasswordException` for an empty password and `InvalidConfigurationException` for settings below the minimum.

## Settings

| | Default | Limits |
|---|---|---|
| Memory | 64 MiB | 64 to 512 MiB |
| Iterations | 4 | 4 to 100 |
| Threads | 1 | 1 to 8 |

OWASP accepts less memory (19 MiB). I went with 64 MiB because it makes guessing on a GPU more expensive. Passwords are limited to 4096 bytes.

## Limits

- If PHP was built without Argon2, it falls back to bcrypt, which only looks at the first 72 bytes of the password.
- On Windows the prompt shows what you type. Use a pipe there.

## Tests

```bash
composer install
composer test
```

## License

MIT, see [LICENSE](LICENSE).
