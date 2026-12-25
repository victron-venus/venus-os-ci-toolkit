# Pinned Codecov integrity regression fixture

`codecov.sh` is the unmodified wrapper from
[codecov-action 84b928902c8a96b3233d9019a0c1384c2a593d32](https://github.com/codecov/codecov-action/blob/84b928902c8a96b3233d9019a0c1384c2a593d32/dist/codecov.sh),
the action pinned by the Python workflow. Its SHA256 is
`b437a5eb6afc85295a8932bd12b6b9b2e0f0a9b8fe5d294e8e8528a88cf25387`.
The upstream MIT license is included.

Tests run this exact wrapper with fake curl, GPG, checksum and sleep commands.
No network access or real downloaded executable is used. The fake uploader
leaves an execution marker, allowing the tests to prove that verification errors
prevent execution while a verified upload failure remains visible as failure.
Update the fixture, hash and action reference together when changing the pin.
