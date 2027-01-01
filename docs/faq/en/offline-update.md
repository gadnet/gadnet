title: An update has to be installed from the SD card
severity: info
summary: Some releases replace software the router cannot change while it runs. They are installed from its SD card with GADNET Card Updater, and your settings stay.

## Why can't this update go over the network?

Most releases replace only the router's own programs, and it installs them by
itself. Now and then a release also replaces the libraries those programs run
on. The router cannot swap those while it is using them, so the panel says the
update has to be installed from the SD card.

## What do I need?

- A computer with Windows 10 or 11, macOS 12 or newer, or Linux. It does not
  need internet: the router prepares everything before it is switched off.
- A microSD card reader (built in, or a small USB reader).
- About 2 GB free on the computer and about 30 minutes.
- Optional: a second microSD card of 16 GB or more, to keep the current card
  untouched as a backup.

## How does it work?

1. In the panel, under **Settings > System updates**, press **Prepare for
   installation from the SD card**. The router downloads the new system while
   it still has internet.
2. Download the program for your computer from the same card (on Windows and
   Linux one file with the new system inside; on macOS two files into one
   folder) and the guide with the exact steps. Then press **Save settings and
   shut down**.
3. Put the router's card into the computer and start **GADNET Card Updater**
   (no installer). It copies the router's settings to a folder on the
   computer, checks the new system's signature, writes it to the card and puts
   the settings back - without internet.
4. Put the card back into the router and switch it on. The first start takes up
   to 10 minutes and the router restarts once by itself. Then everything is as
   before: devices, zones, Wi-Fi, passkeys and certificates.

## Is it safe?

- The router downloads the new system from the GADNET update server; the
  program checks its digital signature again before writing.
- It writes only removable cards and never offers a disk your computer runs from.
- Every part written to the card is read back and compared.
- If the router cannot put the settings back, it does not start as a new,
  empty router: it keeps the copied settings on the card and writes a report to
  the `.gadnet-logs` folder of the card's BOOT drive.

The copy of the settings on your computer contains the router's keys. Delete
the folder (`GADNET-card-updater` in your home folder) once the router works
again.

## Something went wrong

- **The program does not see the card:** try another USB port or reader; on an
  SD adapter, slide the lock switch up.
- **The computer offers to format the card:** choose Cancel. Never format it.
- **The router is not back after 15 minutes:** switch it off, put the card into
  the computer and open the file `offline-restore-....txt` in the `.gadnet-logs`
  folder of the BOOT drive. Run the program again; it takes the settings from
  the card it already wrote.
- **The update stopped while the card was being written** (card pulled out,
  computer switched off) **and the program no longer shows your router:** run
  it again and choose your router under *Settings saved on this computer* -
  the copy it made before writing - then the card to write.
- **The program says it carries no new system:** it did not find the package.
  On macOS keep `gadnet-card-updater` and the `.gadnet-package` file in the
  same folder. Without a package the program downloads the system itself, and
  the computer then needs internet (for example a phone hotspot).
