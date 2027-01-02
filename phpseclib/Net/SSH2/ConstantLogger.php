<?php

declare(strict_types=1);

namespace phpseclib4\Net\SSH2;

use function defined;
use function is_string;
use function str_contains;

/**
 * The logger that NET_SSH2_LOGGING and NET_SFTP_LOGGING create
 *
 * This doesn't implement LoggerInterface, because the constants work without psr/log being installed.
 *
 * @internal
 */
final class ConstantLogger
{
    private ?PacketLog $ssh_log = null;

    private ?PacketLog $sftp_log = null;

    public static function isEnabled(): bool
    {
        return defined('NET_SSH2_LOGGING') || defined('NET_SFTP_LOGGING');
    }

    /**
     * @param array{elapsed: float, since_last?: float, contents?: string, ...} $context
     */
    public function debug(string $message, #[\SensitiveParameter] array $context): void
    {
        $elapsed = $context['elapsed'];
        $contents = $context['contents'] ?? '';

        if (str_contains($message, ' SSH_FXP_')) {
            $this->getSFTPPacketLog()?->add("$message ({$elapsed}s)", $contents);
            return;
        }

        $this->getSSHPacketLog()?->add(match ($message) {
            'Connected' => "(stream_socket_client took {$elapsed}s)",
            '-> identification string' => "-> (network: $elapsed)",
            '<- identification string' => "<- (network: $elapsed)",
            default => "$message (since last: {$context['since_last']}, network: {$elapsed}s)",
        }, $contents);
    }

    /**
     * @return list<string>|string|null
     */
    public function getLog(): array|string|null
    {
        $log = $this->getSSHPacketLog()?->get();

        return is_string($log) && PHP_SAPI !== 'cli' ? "<pre>$log</pre>" : $log;
    }

    /**
     * @return list<string>|string|null
     */
    public function getSFTPLog(): array|string|null
    {
        $log = $this->getSFTPPacketLog();

        return $log === null ? null : $log->get() ?? [];
    }

    /**
     * Closes the file that SSH2::LOG_REALTIME_FILE writes to
     */
    public function close(): void
    {
        $this->ssh_log?->close();
    }

    private function getSSHPacketLog(): ?PacketLog
    {
        // the constant can be defined at any time
        return $this->ssh_log ??= defined('NET_SSH2_LOGGING') ? new PacketLog(NET_SSH2_LOGGING) : null;
    }

    private function getSFTPPacketLog(): ?PacketLog
    {
        return $this->sftp_log ??= defined('NET_SFTP_LOGGING') ? new PacketLog(NET_SFTP_LOGGING) : null;
    }
}
