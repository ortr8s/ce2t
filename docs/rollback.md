# Restoring modifications

Changes from `exploit/esc4`, `exploit/esc5`, `exploit/esc7` and `user/modify` are
journalled in the workspace before the first write, with the values the object had
at that moment. An object this tool created is journalled the same way, with
no previous values: restoring that record deletes the object again. CA security grants
and template publications from `exploit/esc7` record the original and planned CA
property values. `show rollbacks` lists the active workspace's unrestored records,
and `exploit/rollback` restores them:

```text
show rollbacks
use exploit/rollback
run
set DRY_RUN false
run
```

The first run shows the plan; the second performs restoration. The module needs a
connected session with sufficient rights, but no prior scan. It processes directory
records newest first, then CA records newest first. Directory attribute restoration
writes the original values to the recorded distinguished name, including removal of
an originally absent attribute. It does not follow a rename or compare current values
with the recorded write: later changes to those attributes can be overwritten.
An object this tool created is deleted by the objectGUID recorded at creation: a
renamed object is still found, and another object that took the name since is left alone.
A creation record without an objectGUID, because the creation was never confirmed or the
record is older than this check, deletes nothing while an object exists under the name.
Delete that object by hand if it is the tool's; the next `exploit/rollback` run closes the
record once nothing is under the name. CA security and publication records are restored
over MS-CSRA instead. An already restored value closes the record without a write;
otherwise restoration proceeds only if the live value matches the recorded change.
Security descriptors are compared byte for byte. Publication comparison ignores name
case and ordering, while detecting changed names or OIDs.
The comparison is repeated immediately before the write, and the result is read back.
MS-CSRA does not offer an atomic compare-and-set: another administrator can still change
the property between the final read and the write, and that change can be overwritten.
Coordinate CA changes during both modification and rollback. The SQLite journal
is local to the workspace and survives shell exit, a crashed session and a reboot.

A restoration that fails leaves the record open, marked `restore_failed`, and reports the
original values for manual recovery. Writing those values back with another client is
handled on the next run: directory restoration writes the recorded values again;
CA restoration recognizes the original value and closes the record without writing.

For ESC4/ESC5 runs that automatically request and restore, when the write or request
raises an exception or is interrupted, automatic restoration still runs and reports
its outcome immediately, because a write whose reply was
lost may have been applied. A restoration failure is shown alongside the original operation
error, with the journal record needed for recovery. With `AUTO false`, or an ESC5
template name the CA does not publish, the open record is left for explicit rollback.
ESC7 and `user/modify` also leave standing changes for explicit rollback.

Rollback does not revoke certificates, undo certificate requests, delete loot files,
or restore writes made in the separate Schannel LDAP shell. Remote Registry recovery
uses its own cleanup path, described in [CA collection](esc3-verification.md).
