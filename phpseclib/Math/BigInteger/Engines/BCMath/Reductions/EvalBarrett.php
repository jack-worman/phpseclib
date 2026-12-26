<?php

/**
 * BCMath Dynamic Barrett Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines\BCMath\Reductions;

use phpseclib4\Math\BigInteger\Engines\BCMath;
use phpseclib4\Math\BigInteger\Engines\BCMath\Base;

use function bcadd;
use function bccomp;
use function bcdiv;
use function bcmod;
use function bcmul;
use function bcsub;
use function str_repeat;
use function strlen;
use function substr;

/**
 * PHP Barrett Modular Exponentiation Engine
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class EvalBarrett extends Base
{
    /**
     * Custom Reduction Function
     *
     * @see self::generateCustomReduction
     */
    private static \Closure $custom_reduction;

    /**
     * Barrett Modular Reduction
     *
     * This calls a function that's specific to a given modulo.
     */
    protected static function reduce(string $n, string $m): string
    {
        $inline = self::$custom_reduction;
        return $inline($n);
    }

    protected static function generateCustomReduction(BCMath $m, string $class): \Closure
    {
        $m = $m->value;
        $m_length = strlen($m);

        if ($m_length < 5) {
            return self::$custom_reduction = static fn (string $n): string => bcmod($n, $m, 0);
        }

        $cutoff = $m_length + ($m_length >> 1);

        $lhs = '1' . str_repeat('0', $cutoff);
        $u = bcdiv($lhs, $m, 0);
        $m1 = bcsub($lhs, bcmul($u, $m, 0), 0);

        return self::$custom_reduction = static function (string $n) use ($m, $m_length, $u, $m1, $cutoff): string {
            if (strlen($n) > 2 * $m_length) {
                return bcmod($n, $m, 0);
            }

            $lsd = substr($n, -$cutoff);
            $msd = substr($n, 0, -$cutoff);

            $temp = bcmul($msd, $m1, 0);
            $n = bcadd($lsd, $temp, 0);

            $temp = substr($n, 0, 1 - $m_length);
            $temp = bcmul($temp, $u, 0);
            $temp = substr($temp, 0, -($m_length >> 1) - 1);
            $temp = bcmul($temp, $m, 0);

            $result = bcsub($n, $temp, 0);

            if ($result[0] === '-') {
                $result = bcadd($result, '1' . str_repeat('0', $m_length + 1), 0);
            }

            while (bccomp($result, $m) >= 0) {
                $result = bcsub($result, $m, 0);
            }

            return $result;
        };
    }
}
