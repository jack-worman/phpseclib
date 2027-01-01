<?php

declare(strict_types=1);

namespace phpseclib4\Net\SSH2;

/**
 * A channel of an SSH2 connection
 *
 * SSH2 passes its own methods in, so that they don't have to be public for SFTP and SCP to use them.
 *
 * @see \phpseclib4\Net\SSH2::createChannel()
 * @see \phpseclib4\Net\SSH2::startCommand()
 * @internal
 */
final class Channel
{
    /**
     * All closures but the last two take the channel's id first
     *
     * @param \Closure(int, string, string): bool $openSubsystem
     * @param \Closure(int, bool): (string|bool) $read
     * @param \Closure(int, string): void $write
     * @param \Closure(int): bool $isOpen
     * @param \Closure(int): int $packetSize
     * @param \Closure(int): void $close
     * @param \Closure(int): void $release
     * @param \Closure(): void $resetTimeout
     * @param \Closure(int): bool $disconnect
     */
    public function __construct(
        private readonly int $id,
        private readonly \Closure $openSubsystem,
        private readonly \Closure $read,
        private readonly \Closure $write,
        private readonly \Closure $isOpen,
        private readonly \Closure $packetSize,
        private readonly \Closure $close,
        private readonly \Closure $release,
        private readonly \Closure $resetTimeout,
        private readonly \Closure $disconnect
    ) {
    }

    /**
     * Opens the channel and starts a subsystem on it, or runs $command on it if the server refuses the subsystem
     *
     * After a TimeoutException, and after the channel was closed, this can be called again.
     *
     * @return bool false if the server refuses $command too
     */
    public function openSubsystem(string $subsystem, string $command): bool
    {
        return ($this->openSubsystem)($this->id, $subsystem, $command);
    }

    /**
     * Returns the next data that the server sent, leaving out what it sent to stderr
     *
     * @return string|bool true if the channel was closed or reading timed out
     */
    public function read(): string|bool
    {
        return ($this->read)($this->id, true);
    }

    public function write(#[\SensitiveParameter] string $data): void
    {
        ($this->write)($this->id, $data);
    }

    public function isOpen(): bool
    {
        return ($this->isOpen)($this->id);
    }

    /**
     * Returns the most data that one SSH_MSG_CHANNEL_DATA can hold
     */
    public function getPacketSize(): int
    {
        return ($this->packetSize)($this->id);
    }

    /**
     * Closes the channel and waits for the server to close it too
     */
    public function close(): void
    {
        ($this->close)($this->id);
    }

    /**
     * Closes the channel, if it's open, without waiting for the server to close it too
     */
    public function release(): void
    {
        ($this->release)($this->id);
    }

    /**
     * Gives the next packets the full timeout, whatever logging in or an earlier call used up
     */
    public function resetTimeout(): void
    {
        ($this->resetTimeout)();
    }

    /**
     * Drops the whole connection, including its other channels
     */
    public function disconnect(int $reason): void
    {
        ($this->disconnect)($reason);
    }
}
