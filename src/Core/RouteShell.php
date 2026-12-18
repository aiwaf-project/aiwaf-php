<?php

namespace AIWAF\Core;

/**
 * Interactive route tree explorer and exemption manager mirroring Python's _route_shell.
 */
final class RouteShell
{
    /**
     * Build a hierarchical route segment tree from route path strings.
     *
     * @param array<int, string> $routes
     * @return array<string, mixed>
     */
    public static function buildTree(array $routes): array
    {
        $root = [
            'name' => '',
            'full_path' => '/',
            'is_endpoint' => false,
            'children' => [],
        ];

        foreach ($routes as $rawRoute) {
            $norm = Exemptions::normalizePath((string) $rawRoute, null);
            if ($norm === '/' || $norm === '') {
                $root['is_endpoint'] = true;
                continue;
            }
            $segments = array_values(array_filter(explode('/', trim($norm, '/')), static function (string $s): bool {
                return $s !== '';
            }));
            self::insertRoute($root, $segments);
        }

        return $root;
    }

    /**
     * @param array<string, mixed> $node
     * @param array<int, string> $segments
     */
    private static function insertRoute(array &$node, array $segments): void
    {
        if ($segments === []) {
            $node['is_endpoint'] = true;
            return;
        }
        $head = array_shift($segments);
        if (!isset($node['children'][$head])) {
            $prefix = $node['full_path'] === '/' ? '' : rtrim((string) $node['full_path'], '/');
            $node['children'][$head] = [
                'name' => $head,
                'full_path' => $prefix . '/' . $head,
                'is_endpoint' => false,
                'children' => [],
            ];
        }
        self::insertRoute($node['children'][$head], $segments);
    }

    /**
     * @param array<string, mixed> $node
     * @return array<int, array<string, mixed>>
     */
    public static function sortedChildren(array $node): array
    {
        $children = array_values((array) ($node['children'] ?? []));
        usort($children, static function (array $a, array $b): int {
            return strcmp((string) $a['name'], (string) $b['name']);
        });
        return $children;
    }

    /**
     * Run interactive route shell over $stdin/$stdout streams.
     *
     * @param array<int, string> $routes
     * @param resource $stdin
     * @param resource $stdout
     */
    public static function run(array $routes, PolicyCsvStorage $storage, $stdin = STDIN, $stdout = STDOUT): int
    {
        $root = self::buildTree($routes);
        $pathStack = ['root'];

        $resolveNode = static function (array &$tree, array $stack): array {
            $cur = &$tree;
            for ($i = 1, $n = count($stack); $i < $n; $i++) {
                $cur = &$cur['children'][$stack[$i]];
            }
            return $cur;
        };

        $write = static function (string $line) use ($stdout): void {
            fwrite($stdout, $line . PHP_EOL);
        };

        $write("AIWAF route shell. Type 'help' for commands.");

        while (true) {
            $current = $resolveNode($root, $pathStack);
            fwrite($stdout, 'aiwaf:' . $current['full_path'] . '$ ');
            $line = fgets($stdin);
            if ($line === false) {
                $write('');
                $write('Exiting.');
                break;
            }
            $raw = trim($line);

            if ($raw === '' || strtolower($raw) === 'ls') {
                $children = self::sortedChildren($current);
                if (!empty($current['is_endpoint']) && count($pathStack) > 1) {
                    $write('(endpoint) .');
                }
                if ($children === []) {
                    $write('(empty)');
                    continue;
                }
                foreach ($children as $idx => $child) {
                    $suffix = !empty($child['is_endpoint']) ? ' (endpoint)' : '';
                    $write(sprintf('%d. %s/%s', $idx + 1, $child['name'], $suffix));
                }
                continue;
            }

            $parts = preg_split('/\s+/', $raw) ?: [];
            $cmd = strtolower((string) ($parts[0] ?? ''));
            $arg = $parts[1] ?? null;

            if ($cmd === 'quit' || $cmd === 'exit') {
                break;
            }
            if ($cmd === 'help' || $cmd === '?') {
                $write('AIWAF Path Shell Commands:');
                $write('  ls                      # list routes at current level');
                $write('  cd <index|name>         # enter a route segment');
                $write('  up / cd ..              # go up one level');
                $write('  pwd                     # show current path prefix');
                $write('  exempt <index|name|.>   # add path exemption');
                $write('  unexempt <index|name|.> # remove path exemption');
                $write('  exit                    # quit');
                continue;
            }
            if ($cmd === 'up' || $cmd === '..') {
                if (count($pathStack) > 1) {
                    array_pop($pathStack);
                }
                continue;
            }
            if ($cmd === 'pwd') {
                $write((string) $current['full_path']);
                continue;
            }
            if ($cmd === 'cd') {
                if ($arg === null || $arg === '') {
                    $write('Usage: cd <index|name>');
                    continue;
                }
                if ($arg === '..') {
                    if (count($pathStack) > 1) {
                        array_pop($pathStack);
                    }
                    continue;
                }
                if ($arg === '/') {
                    $pathStack = ['root'];
                    continue;
                }
                $target = self::resolveTarget($current, $arg);
                if ($target === null) {
                    $write('Unknown target: ' . $arg);
                    continue;
                }
                $pathStack[] = (string) $target['name'];
                continue;
            }
            if ($cmd === 'exempt') {
                if ($arg === null || $arg === '') {
                    $write('Usage: exempt <index|name|.> [reason]');
                    continue;
                }
                $target = $arg === '.' ? $current : self::resolveTarget($current, $arg);
                if ($target === null) {
                    $write('Unknown target: ' . $arg);
                    continue;
                }
                $path = (string) $target['full_path'];
                $existing = array_change_key_case($storage->readPathExemptions(), CASE_LOWER);
                if (isset($existing[strtolower($path)])) {
                    $write('Already exempt: ' . $path);
                    continue;
                }
                $inlineReason = count($parts) > 2 ? implode(' ', array_slice($parts, 2)) : '';
                if ($inlineReason === '') {
                    fwrite($stdout, 'Reason (optional): ');
                    $reasonLine = fgets($stdin);
                    $inlineReason = $reasonLine !== false ? trim($reasonLine) : '';
                }
                $storage->updatePathExemption($path, $inlineReason !== '' ? $inlineReason : 'Manual exemption', false);
                $write('Added exemption: ' . $path);
                continue;
            }
            if ($cmd === 'unexempt') {
                if ($arg === null || $arg === '') {
                    $write('Usage: unexempt <index|name|.>');
                    continue;
                }
                $target = $arg === '.' ? $current : self::resolveTarget($current, $arg);
                if ($target === null) {
                    $write('Unknown target: ' . $arg);
                    continue;
                }
                $path = (string) $target['full_path'];
                $removed = $storage->updatePathExemption($path, '', true);
                $write($removed ? ('Removed exemption: ' . $path) : ('Not exempt: ' . $path));
                continue;
            }

            $write('Unknown command: ' . $cmd);
        }

        return 0;
    }

    /**
     * @param array<string, mixed> $current
     * @return array<string, mixed>|null
     */
    private static function resolveTarget(array $current, string $arg): ?array
    {
        $children = self::sortedChildren($current);
        if (ctype_digit($arg)) {
            $idx = ((int) $arg) - 1;
            return $children[$idx] ?? null;
        }
        $trimmed = rtrim($arg, '/');
        foreach ($children as $child) {
            if ($child['name'] === $trimmed) {
                return $child;
            }
        }
        return null;
    }
}
