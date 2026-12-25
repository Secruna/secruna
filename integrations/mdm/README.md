# Managed configuration templates

Apache-2.0. These files are deployment inputs for IT, with no product logic or imports.
Use the [managed-configuration schema](../../schemas/managed-config-v1.schema.json) after substitution.

## Preparation

Replace `https://control.example.com` with the organisation's HTTPS Control origin and
`{{secret:enrolment-token:1}}` with a managed enrolment token through the deployment system's protected inputs.
Never commit a rendered file. Select the required clients; the examples explicitly select all three.
Set `{{asserted_user}}` to the assigned user's e-mail, or remove that key when no user is assigned.
The schema is stricter than the CLI in a few cases. It refuses `null` (omit the key instead), key names in another
case, an empty port, an IPv6 zone or embedded IPv4 address in `control_url`, and some long labels and users that mix
ASCII with other characters. It cannot see file ownership, the 64 KiB file limit or a repeated key.
JSON-escape, XML-escape or registry-escape substituted values for their destination; do not use shell evaluation.
Reject unresolved placeholders before installation. In particular, placeholders in asserted_user are not identity validation.

The login templates request `login --managed --if-needed` as the signed-in user.
Install the binary first at the absolute executable path in the template, or adjust that path.
Do not run the login task as root or SYSTEM: use the person's home and key store.
Arrange a retry at the next login after a network or key-store failure; these templates have no retry loop.
Keep the login item, binary and their parent directories administrator-owned and not writable by ordinary users.

## macOS

Deploy `/Library/Application Support/Secruna/managed.json` alongside any profile.
Treat `macos/jamf.mobileconfig` and `macos/intune.mobileconfig` as reference profiles only.
Do not deploy a profile alone. The payload domain is `com.secruna.cli`; the candidate user variables are
Jamf `$EMAIL` and Intune `{{userprincipalname}}`. Confirm expansion on an assigned test device before rollout;
profile parsing does not test the management service's variable substitution. Choose one profile, assign new
payload UUIDs for an independent configuration, and retain its identifiers when updating it.

For the current loader, render `macos/managed.json` and deploy it to
`/Library/Application Support/Secruna/managed.json`, owned by root, mode `0644`; use root-owned `0755`
directories throughout the path. Deploy `macos/com.secruna.managed-login.plist` as
`/Library/LaunchAgents/com.secruna.managed-login.plist`, owned by root, mode `0644`.
Use a user login session with an accessible login keychain. Check launchd execution on a pilot device.

## Windows

Use `windows/managed.reg` as the value/type reference for an Intune device-context deployment or Group Policy
Preferences Registry items at `HKLM\SOFTWARE\Policies\Secruna\CLI` (the native 64-bit registry view).
The first five values are `REG_SZ`; `guard_clients` is comma-separated. The last two values are `REG_DWORD`
with `0` or `1`. For an empty client list, omit `guard_clients`; an empty registry string is not an empty list.
Render the user value from the management inventory; registry imports do not expand MDM variables.
Require SYSTEM or Administrators ownership on the key and its parents through `SOFTWARE\Policies`, with
read access for the user and write access restricted to administrators. A `.reg` import does not set ACLs.

Render both `{{user_sid}}` occurrences in `windows/managed-login.xml` with the assigned user's SID.
Install one Task Scheduler task per user, using the interactive token and least-privilege run level in the template.
Keep the executable at `C:\Program Files\Secruna\secruna.exe`, or update the action path.
Validate the rendered XML with Task Scheduler before registration. Do not select SYSTEM or store a user password.

## Linux

Render `linux/managed.json` and deploy it to `/etc/secruna/managed.json` as root, mode `0644`, with root-owned
`0755` parent directories. Install `linux/secruna-managed-login.service` under `/etc/systemd/user/`, mode `0644`,
and enable it for the intended users through configuration management. Start it in their user session after
the key service is available. Do not enable lingering merely to enrol before a user session exists.
The template refers to `/usr/local/bin/secruna`; adjust it to the installed path.

## Results and troubleshooting

`secruna login --managed` prints what went wrong on standard error and exits with:

| Exit | Meaning |
|---|---|
| 0 | Enrolled, or already enrolled with `--if-needed` |
| 1 | Enrolled, but the first sync did not complete; run `secruna sync` |
| 2 | Not started: no trusted managed configuration, a different `--control-url`, a locked flag, or already enrolled without `--if-needed` |
| 3 | Failed: Control refused the enrolment, did not answer, or a local step failed. A step after the enrolment may have failed: check `secruna status` before a retry |

For exit 3 after a refusal, the message says whether Control did not accept the enrolment token, has no free seat
(organisation limit) or asks to try again later.

`secruna guard doctor` prints a `managed_config` line when a managed configuration exists:

| Finding | Remedy |
|---|---|
| `managed_config_untrusted` | Correct the owner and permissions of the file or policy key and of every parent; the configuration is ignored until then |
| `managed_config_invalid` | Correct the content against the schema. On macOS this also reports a configuration profile without the JSON file |

With `lock_settings`, `secruna config set control.scan_upload` and the `secruna login` flags `--no-timer` and
`--no-scan-upload` exit 2. With `allow_logout` set to `false`, `secruna logout` exits 2. Where logout is allowed it
needs a person at an interactive terminal, so a management script cannot run it: to retire a device, disable its
login item and revoke it on Control.

## Prototype behaviour and limits

`--if-needed` looks only at the local device record; it is not a server health or revocation check.
Inspect device status separately after rollout.
Machine administrators can replace the binary, configuration and login item; do not treat these templates as a
boundary against administrators. Ordinary users need to read the token for enrolment, so administrator-only
write access does not make the token confidential from them. Use short expiry, limited uses and source CIDRs.
The CLI does not yet expose the planned `login --claim` flow; do not present an asserted e-mail as verified identity.
Do not rely on `lock_settings` to stop removal of the scheduler or Guard integration outside CLI configuration.

## Offline validation

Run from the open repository root:

```sh
tools/go test -count=1 ./pkg/schema -run 'TestManaged(ConfigSchema|Templates)$'
tools/go test -count=1 ./internal/managed -run 'TestSchemaAgreesWithLoader$'
```

On macOS:

```sh
plutil -lint integrations/mdm/macos/jamf.mobileconfig integrations/mdm/macos/intune.mobileconfig integrations/mdm/macos/com.secruna.managed-login.plist
```

The Linux CI job calls `integrations/mdm/verify-systemd.sh`: it builds the actual CLI in a temporary directory,
substitutes only its executable path and invokes `systemd-analyze --user verify`.
The Windows platform job calls `integrations/mdm/windows/validate-task.ps1`, using Task Scheduler's validation-only
flag with the runner's SID. Neither check installs or runs a login item. Native CI results and real-device login,
key-store availability, ACL deployment and management-service substitution still require rollout evidence.
