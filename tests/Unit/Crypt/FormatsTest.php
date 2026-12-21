<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Tests\PhpseclibTestCase;

use function basename;
use function glob;
use function sort;
use function trait_exists;

final class FormatsTest extends PhpseclibTestCase
{
    /**
     * @return list<array{string, string}>
     */
    public static function formatFolders(): array
    {
        $folders = [];
        foreach (['DH', 'DSA', 'EC', 'RSA'] as $algorithm) {
            foreach (glob(__DIR__ . "/../../../phpseclib/Crypt/$algorithm/Formats/*", GLOB_ONLYDIR) as $folder) {
                $folders[] = [$algorithm, basename($folder)];
            }
        }
        return $folders;
    }

    /**
     * Every class in an algorithm's Formats/Keys/ and Formats/Signature/ needs to be in its list of formats
     */
    #[DataProvider('formatFolders')]
    public function testFormatList(string $algorithm, string $format): void
    {
        $expected = [];
        foreach (new \DirectoryIterator(__DIR__ . "/../../../phpseclib/Crypt/$algorithm/Formats/$format/") as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $type = "phpseclib4\\Crypt\\$algorithm\\Formats\\$format\\" . $file->getBasename('.php');
            if (!trait_exists($type)) {
                $expected[] = $type;
            }
        }
        $property = new \ReflectionProperty("phpseclib4\\Crypt\\$algorithm", 'formats');
        $formats = $property->getValue();
        $this->assertArrayHasKey($format, $formats);
        $actual = $formats[$format];
        sort($expected);
        sort($actual);
        $this->assertSame($expected, $actual);
    }
}
