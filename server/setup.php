<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}
$directory = __DIR__ . '/planner-private';
$path = $directory . '/install-key.sha256';
if (file_exists($path)) exit("Installation key already exists.\n");
umask(0077);
if (!is_dir($directory)) mkdir($directory, 0700, true);
$code = bin2hex(random_bytes(18));
$handle = fopen($path, 'x');
if (!$handle) exit("Cannot create installation key.\n");
fwrite($handle, hash('sha256', $code));
fclose($handle);
echo "Installation code (save privately): " . $code . "\n";
