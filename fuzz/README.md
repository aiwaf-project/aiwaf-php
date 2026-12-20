# Fuzzing Targets

These targets work with [`nikic/php-fuzzer`](https://github.com/nikic/PHP-Fuzzer).

Run locally (with `php-fuzzer` installed as a dev tool or global PHAR):

```bash
php-fuzzer fuzz fuzz/SqlTokenizerFuzz.php --max-runs=10000
php-fuzzer fuzz fuzz/RcePolicyFuzz.php --max-runs=10000
php-fuzzer fuzz fuzz/RouteRisksFuzz.php --max-runs=10000
```

Each target expects `RegexFailure` to be caught cleanly (fail-closed PCRE error handling) and fails on any other unexpected exception, warning, or hang.
