<?php

namespace phpseclib3\Tests\Unit\Crypt;

use phpseclib3\Tests\PhpseclibTestCase;

class FormatsTest extends PhpseclibTestCase
{
    public static function formatFolders()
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
    /** @dataProvider formatFolders */
    public function testFormatList($algorithm, $format)
    {
        $expected = [];
        foreach (new \DirectoryIterator(__DIR__ . "/../../../phpseclib/Crypt/$algorithm/Formats/$format/") as $file) {
            if ($file->getExtension() != 'php') {
                continue;
            }
            $type = "phpseclib3\\Crypt\\$algorithm\\Formats\\$format\\" . $file->getBasename('.php');
            if (!trait_exists($type)) {
                $expected[] = $type;
            }
        }
        $property = new \ReflectionProperty("phpseclib3\\Crypt\\$algorithm", 'formats');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $formats = $property->getValue();
        $this->assertArrayHasKey($format, $formats);
        $actual = $formats[$format];
        sort($expected);
        sort($actual);
        $this->assertSame($expected, $actual);
    }
}
