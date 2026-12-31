<?php

namespace phpseclib3\Tests\Unit\Math\BigInteger;

use phpseclib3\Math\BigInteger;
use phpseclib3\Math\BigInteger\Engines\BCMath;
use phpseclib3\Math\BigInteger\Engines\GMP;
use phpseclib3\Math\BigInteger\Engines\PHP;
use phpseclib3\Math\BigInteger\Engines\PHP64;
use phpseclib3\Tests\PhpseclibTestCase;

class EnginesTest extends PhpseclibTestCase
{
    public static function engines()
    {
        return [
            [GMP::class, 'GMP'],
            [BCMath::class, 'BCMath'],
            [PHP::class, 'PHP']
        ];
    }

    /**
     * Every class in an engine's folder needs to be in its list of modular exponentiation engines,
     * except for the ones that refuse to be used on their own by declaring their own isValidEngine()
     */
    /** @dataProvider engines */
    public function testModExpEngineList($engine, $dir)
    {
        $path = __DIR__ . "/../../../../phpseclib/Math/BigInteger/Engines/$dir/";
        $expected = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS)) as $file) {
            if ($file->getExtension() != 'php') {
                continue;
            }
            $name = str_replace('/', '\\', substr($file->getPathname(), strlen($path), -4));
            $class = "phpseclib3\\Math\\BigInteger\\Engines\\$dir\\$name";
            $method = new \ReflectionMethod($class, 'isValidEngine');
            if ($method->getDeclaringClass()->getName() != $class) {
                $expected[$name] = $class;
            }
        }
        $actual = $engine::MODEXP_ENGINES;
        ksort($expected);
        ksort($actual);
        $this->assertSame($expected, $actual);
    }

    /**
     * Engine names are case-insensitive
     */
    public function testSetEngineIsCaseInsensitive()
    {
        if (!PHP64::isValidEngine()) {
            self::markTestSkipped('PHP64 engine is not available.');
        }
        $default = BigInteger::getEngine();
        BigInteger::setEngine('php64', ['defaultengine']);
        $engine = BigInteger::getEngine();
        BigInteger::setEngine($default[0], [$default[1]]);
        $this->assertSame(['php64', 'defaultengine'], $engine);
    }

    /**
     * OpenSSL is a modular exponentiation engine, not a main engine
     */
    public function testSetEngineRejectsOpenSSL()
    {
        $default = BigInteger::getEngine();
        $this->expectException(\InvalidArgumentException::class);
        try {
            BigInteger::setEngine('OpenSSL');
        } finally {
            BigInteger::setEngine($default[0], [$default[1]]);
        }
    }
}
