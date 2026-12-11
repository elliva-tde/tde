# Volume encryption for the PostgreSQL data folder (LUKS) – CentOS / RHEL 9–10

`elliva_tde` encrypts chosen columns. Volume encryption protects **everything else
on the disk** (other columns, catalogs, WAL, logs, temporary files) against a stolen
disk, a copied disk image or a decommissioned drive.

It does **not** protect against anyone who can log in to the running server: once
the volume is unlocked and mounted, files read as plain text. Use both together.

> Formatting a disk destroys its contents. Do this on a **new, empty** disk, then
> move the data folder onto it.

## 1. Encrypt a new disk

```bash
lsblk                                  # find the empty disk, e.g. /dev/sdb
dnf -y install cryptsetup

# key file (or use a passphrase; see step 4 for automatic unlocking)
mkdir -p /etc/elliva/luks && chmod 700 /etc/elliva/luks
dd if=/dev/urandom of=/etc/elliva/luks/pgdata.key bs=64 count=1
chmod 400 /etc/elliva/luks/pgdata.key

cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 \
    /dev/sdb /etc/elliva/luks/pgdata.key
cryptsetup luksAddKey /dev/sdb --key-file /etc/elliva/luks/pgdata.key   # add a recovery passphrase
cryptsetup luksHeaderBackup /dev/sdb --header-backup-file /root/sdb-luks-header.img
```

Store the recovery passphrase and the header backup **off the server** (safe,
vault). Without them, a damaged header means the data is gone.

## 2. Create the file system and mount it

```bash
cryptsetup open /dev/sdb pgdata_crypt --key-file /etc/elliva/luks/pgdata.key
mkfs.xfs /dev/mapper/pgdata_crypt
mkdir -p /pgdata
mount /dev/mapper/pgdata_crypt /pgdata
chown postgres:postgres /pgdata && chmod 700 /pgdata
```

## 3. Unlock and mount at boot

```bash
UUID=$(cryptsetup luksUUID /dev/sdb)
echo "pgdata_crypt UUID=$UUID /etc/elliva/luks/pgdata.key luks,discard" >> /etc/crypttab
echo "/dev/mapper/pgdata_crypt /pgdata xfs defaults,nofail 0 0" >> /etc/fstab
systemctl daemon-reload
```

Make PostgreSQL wait for the mount:

```bash
systemctl edit postgresql-18
# add:
# [Unit]
# RequiresMountsFor=/pgdata
```

**Note:** with the key file on the server's own boot disk, a stolen *data disk* is
protected, but a stolen *whole server* is not. For that, use step 4.

## 4. Better: unlock from the network (Clevis + Tang)

The disk unlocks automatically only while the server can reach your Tang server(s)
inside your network. A server or disk taken off-site stays locked.

```bash
dnf -y install clevis clevis-luks clevis-systemd
clevis luks bind -k /etc/elliva/luks/pgdata.key -d /dev/sdb tang '{"url":"http://tang1.internal"}'
# for two Tang servers, either one enough:
#   clevis luks bind -k /etc/elliva/luks/pgdata.key -d /dev/sdb sss '{"t":1,"pins":{"tang":[{"url":"http://tang1.internal"},{"url":"http://tang2.internal"}]}}'
systemctl enable clevis-luks-askpass.path
sed -i 's#/etc/elliva/luks/pgdata.key#none#; s#luks,discard#luks,discard,_netdev#' /etc/crypttab
sed -i 's#xfs defaults,nofail#xfs defaults,nofail,_netdev#' /etc/fstab
```

After testing a reboot, remove the key file from the server (keep the recovery
passphrase off-site):

```bash
cryptsetup luksRemoveKey /dev/sdb /etc/elliva/luks/pgdata.key
shred -u /etc/elliva/luks/pgdata.key
```

## 5. Move the existing data folder

```bash
systemctl stop postgresql-18
rsync -aHAX /var/lib/pgsql/18/data/ /pgdata/data/
# point the service at the new folder
systemctl edit postgresql-18
# [Service]
# Environment=PGDATA=/pgdata/data
systemctl start postgresql-18
su - postgres -c "psql -c 'SHOW data_directory'"
```

Keep the old folder until you have verified the database, then wipe it
(`shred` is not reliable on SSDs; prefer discarding the old disk securely).

## 6. Check

```bash
cryptsetup status pgdata_crypt        # type LUKS2, cipher aes-xts-plain64, key 512 bits
lsblk -f                              # crypto_LUKS on /dev/sdb
```

Reboot test: the server must come back with `/pgdata` mounted and PostgreSQL
running, without anyone typing a passphrase (step 3 or 4).

## Where the elliva_tde keys go

Keep `/etc/elliva/keys` (the elliva_tde key file) **off** the encrypted data disk
and out of database backups. In production use a KMS provider (0.3) instead.
