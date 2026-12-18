<?php

use AIWAF\Core\SqlInjectionPolicy;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestMultipartPolicy extends TestCase
{
    private function body(string $name, string $value, ?string $filename = null): string
    {
        $disposition = 'Content-Disposition: form-data; name="' . $name . '"';
        if ($filename !== null) $disposition .= '; filename="' . $filename . '"';
        return "--testBoundary\r\n" . $disposition . "\r\n\r\n" . $value . "\r\n--testBoundary--\r\n";
    }

    public function testRawMultipartChecksTextFieldsAndFileParts(): void
    {
        $server = ['CONTENT_TYPE' => 'multipart/form-data; boundary=testBoundary'];
        foreach ([
            [$this->body('file', 'PNG bytes', 'shell.php'), 'rce_script_upload'],
            [$this->body('avatar', "<?php system(\$_GET['c']); ?>", 'me.jpg'), 'rce_php'],
            [$this->body('__proto__[admin]', '1'), 'rce_prototype_pollution'],
            [$this->body('state', 'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA'), 'rce_serialized_object'],
            [$this->body('id', '1 OR 1=1'), 'sql_injection'],
        ] as $case) {
            $this->assertSame($case[1], SqlInjectionPolicy::inspect($server, [], [], '/', 65536, $case[0]));
        }
        $this->assertNull(SqlInjectionPolicy::inspect($server, [], [], '/', 65536,
            $this->body('photo', 'JFIF ordinary bytes', 'beach.jpg')));
    }

    public function testParsedPhpUploadsCheckNamesAndContent(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'aiwaf_upload_');
        try {
            file_put_contents($file, 'ordinary content');
            $files = ['avatar' => ['name' => 'shell.php', 'tmp_name' => $file, 'error' => UPLOAD_ERR_OK]];
            $this->assertSame('rce_script_upload', SqlInjectionPolicy::inspect([], [], [], '/', 65536, null, $files));
            $files['avatar']['name'] = 'photo.jpg';
            $this->assertNull(SqlInjectionPolicy::inspect([], [], [], '/', 65536, null, $files));
            file_put_contents($file, "<?php system(\$_GET['c']); ?>");
            $this->assertSame('rce_php', SqlInjectionPolicy::inspect([], [], [], '/', 65536, null, $files));
            $nested = ['photos' => ['name' => ['x' => 'shell.php'], 'tmp_name' => ['x' => $file],
                'error' => ['x' => UPLOAD_ERR_OK]]];
            $this->assertSame('rce_script_upload', SqlInjectionPolicy::inspect([], [], [], '/', 65536, null, $nested));
        } finally {
            @unlink($file);
        }
    }
}
