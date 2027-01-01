<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2015-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Net\SFTP;
use phpseclib4\Net\SSH2;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

use function bin2hex;
use function random_bytes;

/**
 * This class provides each test method with a new and empty $this->scratchDir.
 */
abstract class SFTPTestCase extends PhpseclibFunctionalTestCase
{
    protected ?SSH2 $ssh = null;
    protected ?SFTP $sftp = null;
    protected string $scratchDir;

    public function setUp(): void
    {
        parent::setUp();
        $this->scratchDir = 'phpseclib-sftp-scratch-' . bin2hex(random_bytes(8));

        $this->ssh = new SSH2($this->getEnv('SSH_HOSTNAME'));
        $this->assertTrue($this->ssh->login(
            $this->getEnv('SSH_USERNAME'),
            $this->getEnv('SSH_PASSWORD')
        ));
        $this->sftp = new SFTP($this->ssh);
        $this->sftp->mkdir($this->scratchDir);
        $this->sftp->chdir($this->scratchDir);
    }

    public function tearDown(): void
    {
        if ($this->sftp !== null) {
            $this->sftp->chdir($this->getEnv('SSH_HOME'));
            $this->sftp->delete($this->scratchDir);
        }
        parent::tearDown();
    }
}
