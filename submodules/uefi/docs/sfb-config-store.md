# Menu configuration

The menu reads the existing `persist/efisp/settings.fat` file through the ext4 image mapping layer. It does not format the image automatically or write a FAT volume over the raw boot partition. A valid `persist/efisp/MENU.ID` identifies the boot directory. Duplicate candidate containers are rejected.

`CONFIG/ENTRIES.CFG` holds the ordered menu. On first migration, the existing `efisp/BOOTENTRIES` and nested lists are imported, together with valid saved default and custom entries. Canoe keeps its three raw settings records; Hawi keeps the existing three records in `SETTINGS.BIN`. Existing lists take precedence over migration.

The application manages the same file under a shared root operation lock. Configuration exports publish only the bounded settings image, never the raw boot partition or the full persist partition.
