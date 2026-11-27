import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it, expect, vi } from 'vitest';

const h = vi.hoisted(() => ({
  spawnSync: vi.fn(),
}));

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawnSync: h.spawnSync,
}));

import { checkLbugNative } from '../../src/core/lbug/native-check.js';

describe('WSL native binary diagnostics (#1220)', () => {
  it.each([64, 8192])(
    'provides Linux installation guidance for a Windows binary under WSL (PE offset %i)',
    (peOffset) => {
      const pkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lbug-wsl-'));
      const originalPlatform = Object.getOwnPropertyDescriptor(process, 'platform')!;

      try {
        const binary = Buffer.alloc(peOffset + 64);
        binary.write('MZ', 0, 'ascii');
        binary.writeUInt32LE(peOffset, 60);
        binary.write('PE\0\0', peOffset, 'ascii');

        fs.writeFileSync(path.join(pkgDir, 'lbugjs.node'), binary);

        h.spawnSync.mockReturnValue({
          status: 1,
          signal: null,
          stderr: 'Error: lbugjs.node: invalid ELF header',
        });

        vi.stubEnv('WSL_DISTRO_NAME', 'Ubuntu');

        Object.defineProperty(process, 'platform', {
          value: 'linux',
        });

        const result = checkLbugNative(pkgDir);

        expect(result.ok).toBe(false);
        expect(result.kind).toBe('load_failed');
        expect(result.message).toContain('WSL');
        expect(result.message).toContain('Linux');
        expect(result.message).toContain('command -v gitnexus');
        expect(result.message).not.toContain('To repair:');
      } finally {
        Object.defineProperty(process, 'platform', originalPlatform);
        vi.unstubAllEnvs();
        h.spawnSync.mockReset();
        fs.rmSync(pkgDir, { recursive: true, force: true });
      }
    },
  );
});

describe('WSL diagnostic boundary cases', () => {
  it.each([
    {
      name: 'Windows binary outside WSL',
      platform: 'linux',
      wsl: undefined,
      interop: undefined,
      format: 'pe',
      status: 1,
      specialized: false,
    },
    {
      name: 'Windows runtime with WSL environment variable',
      platform: 'win32',
      wsl: 'Ubuntu',
      interop: undefined,
      format: 'pe',
      status: 1,
      specialized: false,
    },
    {
      name: 'ELF binary under WSL',
      platform: 'linux',
      wsl: 'Ubuntu',
      interop: undefined,
      format: 'elf',
      status: 1,
      specialized: false,
    },
    {
      name: 'truncated MZ header under WSL',
      platform: 'linux',
      wsl: 'Ubuntu',
      interop: undefined,
      format: 'truncated',
      status: 1,
      specialized: false,
    },
    {
      name: 'WSL detected through WSL_INTEROP',
      platform: 'linux',
      wsl: undefined,
      interop: '/run/WSL/test',
      format: 'pe',
      status: 1,
      specialized: true,
    },
    {
      name: 'successful native load under WSL',
      platform: 'linux',
      wsl: 'Ubuntu',
      interop: undefined,
      format: 'elf',
      status: 0,
      specialized: false,
    },
  ])('$name', (scenario) => {
    const pkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lbug-wsl-boundary-'));
    const originalPlatform = Object.getOwnPropertyDescriptor(process, 'platform')!;

    try {
      const binary = Buffer.alloc(scenario.format === 'truncated' ? 2 : 128);

      if (scenario.format === 'elf') {
        Buffer.from([0x7f, 0x45, 0x4c, 0x46]).copy(binary);
      } else {
        binary.write('MZ', 0, 'ascii');

        if (scenario.format === 'pe') {
          binary.writeUInt32LE(64, 60);
          binary.write('PE\0\0', 64, 'ascii');
        }
      }

      fs.writeFileSync(path.join(pkgDir, 'lbugjs.node'), binary);

      vi.stubEnv('WSL_DISTRO_NAME', scenario.wsl);
      vi.stubEnv('WSL_INTEROP', scenario.interop);

      Object.defineProperty(process, 'platform', {
        value: scenario.platform,
      });

      h.spawnSync.mockReturnValue({
        status: scenario.status,
        signal: null,
        stderr: scenario.status === 0 ? '' : 'Error: lbugjs.node: invalid ELF header',
      });

      const result = checkLbugNative(pkgDir);

      if (scenario.status === 0) {
        expect(result.ok).toBe(true);
        expect(result.message).toBeUndefined();
      } else {
        expect(result.ok).toBe(false);
        expect(result.kind).toBe('load_failed');

        if (scenario.specialized) {
          expect(result.message).toContain('WSL');
          expect(result.message).not.toContain('To repair:');
        } else {
          expect(result.message).toContain('To repair:');
          expect(result.message).not.toContain('A Windows native binary was detected');
        }
      }
    } finally {
      Object.defineProperty(process, 'platform', originalPlatform);
      vi.unstubAllEnvs();
      h.spawnSync.mockReset();
      fs.rmSync(pkgDir, { recursive: true, force: true });
    }
  });
});
