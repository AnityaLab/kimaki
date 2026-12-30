// Regression test for GHSA-mrhx-c7xc-m3w5 (zod < 4.6.6) and
// GHSA-37g9-w4hg-h9qr (ws >= 8.0.0 < 8.23.0).

import fs from 'node:fs'
import path from 'node:path'
import { expect, test } from 'vitest'

type Semver = {
  major: number
  minor: number
  patch: number
  prerelease: boolean
}

function parseSemver(raw: string): Semver | null {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-.+)?$/.exec(raw)
  if (!match) return null
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: raw.includes('-'),
  }
}

function isAtLeast(version: Semver, min: [number, number, number]): boolean {
  if (version.major !== min[0]) return version.major > min[0]
  if (version.minor !== min[1]) return version.minor > min[1]
  if (version.patch !== min[2]) return version.patch > min[2]
  return !version.prerelease
}

function lockfilePackageVersions(lockfile: string, name: string): string[] {
  const versions: string[] = []
  let inPackages = false
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const entryRe = new RegExp(`^  '?${escaped}@([^':]+)'?:$`)

  for (const line of lockfile.split('\n')) {
    if (line === 'packages:') {
      inPackages = true
      continue
    }
    if (inPackages && (line === '---' || /^[a-zA-Z]/.test(line))) {
      inPackages = false
      continue
    }
    if (!inPackages) continue
    const match = entryRe.exec(line)
    if (match?.[1]) {
      versions.push(match[1])
    }
  }
  return versions
}

test('kimaki/package.json requires patched zod >= 4.6.6', () => {
  const pkgPath = path.join(import.meta.dirname, '../package.json')
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
    dependencies?: Record<string, string>
  }
  const range = pkg.dependencies?.['zod']
  expect(range).toBeDefined()
  const floor = range?.replace(/^(?:\^|>=)/, '') ?? ''
  const parsed = parseSemver(floor)
  expect(parsed).not.toBeNull()
  expect(isAtLeast(parsed!, [4, 6, 6])).toBe(true)
})

test('pnpm-lock.yaml resolves no vulnerable zod (<4.6.6) or ws (>=8.0.0 <8.23.0)', () => {
  const lockfilePath = path.join(import.meta.dirname, '../../pnpm-lock.yaml')
  const lockfile = fs.readFileSync(lockfilePath, 'utf8')

  const zodVersions = lockfilePackageVersions(lockfile, 'zod')
  expect(zodVersions.length).toBeGreaterThan(0)
  for (const raw of zodVersions) {
    const parsed = parseSemver(raw)
    expect(parsed, `zod@${raw}`).not.toBeNull()
    if (parsed && parsed.major === 4) {
      expect(isAtLeast(parsed, [4, 6, 6]), `vulnerable zod@${raw} (GHSA-mrhx-c7xc-m3w5)`).toBe(true)
    }
  }

  const wsVersions = lockfilePackageVersions(lockfile, 'ws')
  expect(wsVersions.length).toBeGreaterThan(0)
  for (const raw of wsVersions) {
    const parsed = parseSemver(raw)
    expect(parsed, `ws@${raw}`).not.toBeNull()
    if (parsed && parsed.major === 8) {
      expect(isAtLeast(parsed, [8, 23, 0]), `vulnerable ws@${raw} (GHSA-37g9-w4hg-h9qr)`).toBe(true)
    }
  }
})
