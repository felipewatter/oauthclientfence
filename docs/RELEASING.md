# Release process

1. Update version in oauthclientfence/__init__.py, changelog and release notes. Review the diff, run tests and smoke build locally.
2. Push the approved commit to main. Wait for all 12 CI matrix jobs to succeed on that exact commit. Protect main and require review/status checks; enable private vulnerability reporting in settings.
3. Create a new immutable-by-policy version tag on the approved commit, e.g. `git tag v1.0.0 <approved-commit>` then `git push origin v1.0.0`. Never move or reuse tags. Configure repository tag protection / immutable releases where available.
4. Release workflow independently repeats the 12-job matrix, checks tag/version, builds assets, verifies SHA-256, and creates a release only after every job passes. An existing release causes failure rather than overwriting assets. No PyPI publication is configured. If tag creation through an integration suppresses push workflows, manually trigger a maintainer-approved release process or push from an authenticated local Git client; never report success without verifying the actual run and release.
5. Verify the release URL, tag target, assets and checksums. Checksums are integrity checks, not signatures.
