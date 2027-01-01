<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Net\SCP;
use phpseclib4\Net\SFTP;

use function trim;

final class SFTPSharedConnectionTest extends SFTPTestCase
{
    public function testSharedConnection(): void
    {
        $home = $this->getEnv('SSH_HOME');
        $other = new SFTP($this->ssh);
        $scp = new SCP($this->ssh);

        $this->assertSame($home, $other->pwd());
        $this->assertSame("$home/$this->scratchDir", $this->sftp->pwd());

        $scp->put("$this->scratchDir/file.txt", 'scp');
        $this->assertSame('scp', $this->sftp->get('file.txt'));
        $this->sftp->put('file.txt', 'sftp');
        $this->assertSame('sftp', $other->get("$this->scratchDir/file.txt"));
        $this->assertSame('sftp', $scp->get("$this->scratchDir/file.txt"));
        $this->assertSame($home, trim($this->ssh->exec('pwd')));
        $this->assertSame(2, $this->ssh->getOpenChannelCount());

        unset($other);
        $this->assertSame(1, $this->ssh->getOpenChannelCount());
        $this->assertSame('sftp', $this->sftp->get('file.txt'));
    }

    public function testReconnect(): void
    {
        $this->ssh->disconnect();
        $this->assertTrue($this->ssh->login($this->getEnv('SSH_USERNAME'), $this->getEnv('SSH_PASSWORD')));

        $this->assertSame($this->getEnv('SSH_HOME'), $this->sftp->pwd());
        $this->assertTrue($this->sftp->is_dir($this->scratchDir));
    }
}
