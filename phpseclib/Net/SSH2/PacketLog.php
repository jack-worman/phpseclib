<?php

declare(strict_types=1);

namespace phpseclib4\Net\SSH2;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\InvalidModeException;
use phpseclib4\Net\SSH2;

use function array_shift;
use function count;
use function dechex;
use function defined;
use function fclose;
use function flush;
use function fopen;
use function fseek;
use function ftell;
use function fwrite;
use function is_resource;
use function ob_flush;
use function ord;
use function preg_replace;
use function preg_replace_callback;
use function str_pad;
use function strlen;
use function substr;

/**
 * The log that one of the logging constants asks for
 *
 * @see ConstantLogger
 * @internal
 */
final class PacketLog
{
    /**
     * @var list<string>
     */
    private array $headers = [];

    /**
     * @var list<string>
     */
    private array $contents = [];

    /**
     * Should never exceed SSH2::LOG_MAX_SIZE
     */
    private int $size = 0;

    /**
     * @var resource|false|closed-resource|null
     */
    private $realtime_file;

    private int $realtime_size = 0;

    private bool $realtime_wrap = false;

    public function __construct(private readonly int $mode)
    {
    }

    public function add(string $header, #[\SensitiveParameter] string $contents): void
    {
        switch ($this->mode) {
            // useful for benchmarks
            case SSH2::LOG_SIMPLE:
                $this->headers[] = $header;
                break;
            case SSH2::LOG_SIMPLE_REALTIME:
                echo $header;
                echo PHP_SAPI === 'cli' ? "\r\n" : '<br>';
                @flush();
                @ob_flush();
                break;
            // the most useful log for SSH2
            case SSH2::LOG_COMPLEX:
                $this->headers[] = $header;
                $this->size += strlen($contents);
                $this->contents[] = $contents;
                while ($this->size > SSH2::LOG_MAX_SIZE) {
                    $this->size -= strlen(array_shift($this->contents));
                    array_shift($this->headers);
                }
                break;
            // dump the output out realtime; packets may be interspersed with non packets
            case SSH2::LOG_REALTIME:
                switch (PHP_SAPI) {
                    case 'cli':
                        $start = "\r\n";
                        $stop = "\r\n";
                        break;
                    default:
                        $start = '<pre>';
                        $stop = '</pre>';
                }
                echo $start . self::format([$contents], [$header]) . $stop;
                @flush();
                @ob_flush();
                break;
            // basically the same thing as SSH2::LOG_REALTIME with the caveat that NET_SSH2_LOG_REALTIME_FILENAME
            // needs to be defined and that the resultant log file will be capped out at SSH2::LOG_MAX_SIZE.
            // the earliest part of the log file is denoted by the first <<< START >>> and is not going to necessarily
            // at the beginning of the file
            case SSH2::LOG_REALTIME_FILE:
                if ($this->realtime_file === null) {
                    if (!defined('NET_SSH2_LOG_REALTIME_FILENAME')) {
                        throw new InvalidModeException('NET_SSH2_LOG_REALTIME_FILENAME must be defined');
                    }
                    // PHP doesn't seem to like using constants in fopen()
                    $filename = NET_SSH2_LOG_REALTIME_FILENAME;
                    $this->realtime_file = fopen($filename, 'w');
                }
                if (!is_resource($this->realtime_file)) {
                    break;
                }
                $entry = self::format([$contents], [$header]);
                if ($this->realtime_wrap) {
                    $temp = "<<< START >>>\r\n";
                    $entry .= $temp;
                    fseek($this->realtime_file, ftell($this->realtime_file) - strlen($temp));
                }
                $this->realtime_size += strlen($entry);
                if ($this->realtime_size > SSH2::LOG_MAX_SIZE) {
                    fseek($this->realtime_file, 0);
                    $this->realtime_size = strlen($entry);
                    $this->realtime_wrap = true;
                }
                fwrite($this->realtime_file, $entry);
        }
    }

    /**
     * @return list<string>|string|null null if nothing is kept in this mode
     */
    public function get(): array|string|null
    {
        return match ($this->mode) {
            SSH2::LOG_SIMPLE => $this->headers,
            SSH2::LOG_COMPLEX => self::format($this->contents, $this->headers),
            default => null,
        };
    }

    public function close(): void
    {
        if (is_resource($this->realtime_file)) {
            fclose($this->realtime_file);
        }
    }

    /**
     * Formats a log for printing
     *
     * @param list<string> $contents
     * @param list<string> $headers
     */
    public static function format(#[\SensitiveParameter] array $contents, array $headers): string
    {
        $output = '';
        for ($i = 0; $i < count($contents); $i++) {
            $output .= $headers[$i];
            $current_log = $contents[$i];
            $j = 0;
            if (strlen($current_log)) {
                $output .= "\r\n";
            }
            do {
                if (strlen($current_log)) {
                    $output .= str_pad(dechex($j), 7, '0', STR_PAD_LEFT) . '0  ';
                }
                $fragment = Strings::shift($current_log, 16);
                $hex = substr(preg_replace_callback('#.#s', static fn (array $matches): string => ':' . str_pad(dechex(ord($matches[0])), 2, '0', STR_PAD_LEFT), $fragment), 1);
                // replace non ASCII printable characters with dots
                // http://en.wikipedia.org/wiki/ASCII#ASCII_printable_characters
                // also replace < with a . since < messes up the output on web browsers
                $raw = preg_replace('#[^\x20-\x7E]|<#', '.', $fragment);
                $output .= str_pad($hex, 49, ' ') . $raw . "\r\n";
                $j++;
            } while (strlen($current_log));
            $output .= "\r\n";
        }

        return $output;
    }
}
