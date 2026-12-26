<?php

/**
 * PHP Dynamic Barrett Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines\PHP\Reductions;

use phpseclib4\Math\BigInteger\Engines\PHP;
use phpseclib4\Math\BigInteger\Engines\PHP\Base;

use function abs;
use function array_unshift;
use function count;
use function floor;
use function fmod;
use function is_float;

/**
 * PHP Dynamic Barrett Modular Exponentiation Engine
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
     * This calls a dynamically generated loop unrolled function that's specific to a given modulo.
     * Array lookups are avoided as are if statements testing for how many bits the host OS supports, etc.
     *
     * @param list<int> $n
     * @param list<int> $m
     * @return list<int>
     */
    protected static function reduce(array $n, array $m, string $class): array
    {
        $inline = self::$custom_reduction;
        return $inline($n);
    }

    protected static function generateCustomReduction(PHP $m, string $class): \Closure
    {
        $m_length = count($m->value);

        $rhs = new $class();
        $rhs->value = $m->value;
        $divide = static function (array $n) use ($rhs, $class): array {
            $lhs = new $class();
            $lhs->value = $n;
            [, $temp] = $lhs->divide($rhs);
            return $temp->value;
        };

        if ($m_length < 5) {
            return self::$custom_reduction = $divide;
        }

        // the number of digits up to which Barrett reduction works
        $max_length = 2 * $m_length;

        $correctionNeeded = false;
        if ($m_length & 1) {
            $correctionNeeded = true;
            $m = clone $m;
            array_unshift($m->value, 0);
            $m_length++;
            $max_length++;
        }

        $lhs = new $class();
        $lhs_value = &$lhs->value;

        $lhs_value = self::array_repeat(0, $m_length + ($m_length >> 1));
        $lhs_value[] = 1;

        [$u, $m1] = $lhs->divide($m);

        if ($class::BASE != 26) {
            $u = $u->value;
        } else {
            $lhs_value = self::array_repeat(0, 2 * $m_length);
            $lhs_value[] = 1;

            [$u] = $lhs->divide($m);
            $u = $u->value;
        }

        $m = $m->value;
        $m1 = $m1->value;

        $cutoff = count($m) + (count($m) >> 1);

        $code = 'if (count($n) > ' . $max_length . ') {
                return $divide($n);
            }';
        if ($correctionNeeded) {
            $code .= 'array_unshift($n, 0);';
        }

        $code .= '
            $lsd = array_slice($n, 0, ' . $cutoff . ');
            $msd = array_slice($n, ' . $cutoff . ');';

        $code .= self::generateInlineTrim('msd');
        $code .= self::generateInlineMultiply('msd', $m1, 'temp', $class);
        $code .= self::generateInlineAdd('lsd', 'temp', 'n', $class);

        $code .= '$temp = array_slice($n, ' . (count($m) - 1) . ');';
        $code .= self::generateInlineMultiply('temp', $u, 'temp2', $class);
        $code .= self::generateInlineTrim('temp2');

        $code .= $class::BASE == 26 ?
            '$temp = array_slice($temp2, ' . (count($m) + 1) . ');' :
            '$temp = array_slice($temp2, ' . ((count($m) >> 1) + 1) . ');';
        $code .= self::generateInlineMultiply('temp', $m, 'temp2', $class);
        $code .= self::generateInlineTrim('temp2');

        $code .= self::generateInlineSubtract2('n', 'temp2', 'temp', $class);

        $subcode = self::generateInlineSubtract1('temp', $m, 'temp2', $class);
        $subcode .= '$temp = $temp2;';

        $code .= self::generateInlineCompare($m, 'temp', $subcode);

        if ($correctionNeeded) {
            $code .= 'array_shift($temp);';
        }

        $code .= 'return $temp;';

        return self::$custom_reduction = eval('return static function (array $n) use ($divide): array { ' . $code . '};');
    }

    /**
     * Inline Split
     *
     * Splits $value into a digit and what's left for the next one
     */
    private static function generateInlineSplit(string $value, string $digit, string $carry, string $class): string
    {
        return $class::BASE === 26 ?
            $carry . ' = intval(' . $value . ' / ' . $class::BASE_FULL . ');' . $digit . ' = (int) (' . $value . ' - ' . $class::BASE_FULL . ' * ' . $carry . ');' :
            $carry . ' = ' . $value . ' >> ' . $class::BASE . ';' . $digit . ' = ' . $value . ' & ' . $class::MAX_DIGIT . ';';
    }

    /**
     * Inline Trim
     *
     * Removes leading zeros
     */
    private static function generateInlineTrim(string $name): string
    {
        return '
            for ($i = count($' . $name . ') - 1; $i >= 0; --$i) {
                if ($' . $name . '[$i]) {
                    break;
                }
                unset($' . $name . '[$i]);
            }';
    }

    /**
     * Inline Multiply (unknown, known)
     *
     * @param list<int> $arr
     */
    private static function generateInlineMultiply(string $input, array $arr, string $output, string $class): string
    {
        if (!count($arr)) {
            return '$' . $output . ' = [];';
        }

        $regular = '
            $length = count($' . $input . ');
            if (!$length) {
                $' . $output . ' = [];
            }else{
            $' . $output . ' = array_fill(0, $length + ' . count($arr) . ', 0);
            for ($i = 0; $i < $length; ++$i) {
                $digit = $' . $input . '[$i];
                $k = $i;
                $carry = 0;';

        for ($j = 0; $j < count($arr); $j++) {
            $regular .= '
                $subtemp = $' . $output . '[$k] + $digit * ' . $arr[$j] . ' + $carry;';
            $regular .= self::generateInlineSplit('$subtemp', '$' . $output . '[$k]', '$carry', $class);
            $regular .= '++$k;';
        }

        $regular .= '$' . $output . '[$k] = $carry; }}';

        // TODO: use Karatsuba multiplication for large numbers
        return $regular;
    }

    /**
     * Inline Addition
     */
    private static function generateInlineAdd(string $x, string $y, string $result, string $class): string
    {
        $code = '
            $length = max(count($' . $x . '), count($' . $y . '));
            $' . $result . ' = array_pad($' . $x . ', $length + 1, 0);
            $_' . $y . ' = array_pad($' . $y . ', $length, 0);
            $carry = 0;
            for ($i = 0, $j = 1; $j < $length; $i+=2, $j+=2) {
                $sum = ($' . $result . '[$j] + $_' . $y . '[$j]) * ' . $class::BASE_FULL . '
                           + $' . $result . '[$i] + $_' . $y . '[$i] +
                           $carry;
                $carry = $sum >= ' . self::float2string($class::MAX_DIGIT2) . ';
                $sum = $carry ? $sum - ' . self::float2string($class::MAX_DIGIT2) . ' : $sum;';

        $code .= self::generateInlineSplit('$sum', '$' . $result . '[$i]', '$' . $result . '[$j]', $class);
        $code .= '
            }
            if ($j == $length) {
                $sum = $' . $result . '[$i] + $_' . $y . '[$i] + $carry;
                $carry = $sum >= ' . self::float2string($class::BASE_FULL) . ';
                $' . $result . '[$i] = $carry ? $sum - ' . self::float2string($class::BASE_FULL) . ' : $sum;
                ++$i;
            }
            if ($carry) {
                for (; $' . $result . '[$i] == ' . $class::MAX_DIGIT . '; ++$i) {
                    $' . $result . '[$i] = 0;
                }
                ++$' . $result . '[$i];
            }';
        $code .= self::generateInlineTrim($result);

        return $code;
    }

    /**
     * Inline Subtraction 2
     *
     * For when $known is more digits than $unknown. This is the harder use case to optimize for.
     */
    private static function generateInlineSubtract2(string $known, string $unknown, string $result, string $class): string
    {
        $code = '
            $' . $result . ' = $' . $known . ';
            $carry = 0;
            $size = count($' . $unknown . ');
            for ($i = 0, $j = 1; $j < $size; $i+= 2, $j+= 2) {
                $sum = ($' . $known . '[$j] - $' . $unknown . '[$j]) * ' . $class::BASE_FULL . ' + $' . $known . '[$i]
                    - $' . $unknown . '[$i]
                    - $carry;
                $carry = $sum < 0;
                if ($carry) {
                    $sum+= ' . self::float2string($class::MAX_DIGIT2) . ';
                }';
        $code .= self::generateInlineSplit('$sum', '$' . $result . '[$i]', '$' . $result . '[$j]', $class);
        $code .= '
            }
            if ($j == $size) {
                $sum = $' . $known . '[$i] - $' . $unknown . '[$i] - $carry;
                $carry = $sum < 0;
                $' . $result . '[$i] = $carry ? $sum + ' . $class::BASE_FULL . ' : $sum;
                ++$i;
            }

            if ($carry) {
                for (; !$' . $result . '[$i]; ++$i) {
                    $' . $result . '[$i] = ' . $class::MAX_DIGIT . ';
                }
                --$' . $result . '[$i];
            }';

        $code .= self::generateInlineTrim($result);

        return $code;
    }

    /**
     * Inline Subtraction 1
     *
     * For when $unknown is more digits than $known. This is the easier use case to optimize for.
     *
     * @param list<int> $known
     */
    private static function generateInlineSubtract1(string $unknown, array $known, string $result, string $class): string
    {
        $code = '$' . $result . ' = $' . $unknown . ';';
        for ($i = 0, $j = 1; $j < count($known); $i += 2, $j += 2) {
            $code .= '$sum = $' . $unknown . '[' . $j . '] * ' . $class::BASE_FULL . ' + $' . $unknown . '[' . $i . '] - ';
            $code .= self::float2string($known[$j] * $class::BASE_FULL + $known[$i]);
            if ($i !== 0) {
                $code .= ' - $carry';
            }

            $code .= ';
                if ($carry = $sum < 0) {
                    $sum+= ' . self::float2string($class::MAX_DIGIT2) . ';
                }';
            $code .= self::generateInlineSplit('$sum', '$' . $result . '[' . $i . ']', '$' . $result . '[' . $j . ']', $class);
        }

        $code .= '$i = ' . $i . ';';

        if ($j === count($known)) {
            $code .= '
                $sum = $' . $unknown . '[' . $i . '] - ' . $known[$i] . ' - $carry;
                $carry = $sum < 0;
                $' . $result . '[' . $i . '] = $carry ? $sum + ' . $class::BASE_FULL . ' : $sum;
                ++$i;';
        }

        $code .= '
            if ($carry) {
                for (; !$' . $result . '[$i]; ++$i) {
                    $' . $result . '[$i] = ' . $class::MAX_DIGIT . ';
                }
                --$' . $result . '[$i];
            }';
        $code .= self::generateInlineTrim($result);

        return $code;
    }

    /**
     * Inline Comparison
     *
     * If $unknown >= $known then loop
     *
     * @param list<int> $known
     */
    private static function generateInlineCompare(array $known, string $unknown, string $subcode): string
    {
        $code = '
            while (true) {
            $clength = count($' . $unknown . ');
            switch (true) {
                case $clength < ' . count($known) . ':
                    break 2;
                case $clength > ' . count($known) . ':
                    break;';
        for ($i = count($known) - 1; $i >= 0; $i--) {
            $code .= '
                case $' . $unknown . '[' . $i . '] > ' . $known[$i] . ':
                    break;
                case $' . $unknown . '[' . $i . '] < ' . $known[$i] . ':
                    break 2;';
        }

        return $code . '
            }
            ' . $subcode . '
            }';
    }

    /**
     * Convert a float to a string
     *
     * If you do echo floatval(pow(2, 52)) you'll get 4.6116860184274E+18. It /can/ be displayed without a loss of
     * precision but displayed in this way there will be precision loss, hence the need for this method.
     */
    private static function float2string(int|float $num): string
    {
        if (!is_float($num)) {
            return (string) $num;
        }

        if ($num < 0) {
            return '-' . self::float2string(abs($num));
        }

        $temp = '';
        while ($num) {
            $temp = fmod($num, 10) . $temp;
            $num = floor($num / 10);
        }

        return $temp;
    }
}
