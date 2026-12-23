use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tailtalk_packets::afp::{
    mangle_name, AFP2_MAX_NAME_LEN, AfpError, CreateFlag, FPByteRangeLockFlags, FPDelete,
    FPDirectoryBitmap, FPEnumerate, FPFileBitmap, FPRead, FPSetForkParms, FPVolume,
    FPVolumeBitmap, FileType, FinderFlags, FinderInfo, ForkType, PRODOS_INFO_LEN, ProdosInfo,
    VolumeSignature,
};
use encoding_rs::MACINTOSH;

use crate::time_to_afp;
use tracing::{error, info};
#[cfg(unix)]
use xattr;

/// Extended attribute name for the 32-byte Finder Info blob.
/// macOS uses no namespace prefix; Linux requires the "user." namespace.
/// On Windows we use an NTFS Alternate Data Stream instead (no xattr crate needed).
#[cfg(target_os = "macos")]
const FINDER_INFO_XATTR: &str = "com.apple.FinderInfo";
#[cfg(all(unix, not(target_os = "macos")))]
const FINDER_INFO_XATTR: &str = "user.com.apple.FinderInfo";
/// ADS stream name appended to the file path as "path:com.apple.FinderInfo".
#[cfg(windows)]
const FINDER_INFO_STREAM: &str = "com.apple.FinderInfo";

/// Whether a directory entry is hidden from the client. Symlinks are hidden
/// for now since following them could loop or escape the volume.
fn is_hidden_entry(name: &str, file_type: std::fs::FileType) -> bool {
    name == ".tailtalk" || name == ".AppleDesktop" || file_type.is_symlink()
}

/// Classic Mac OS four-character type/creator codes for a file.
struct TypeCreator {
    file_type: [u8; 4],
    creator: [u8; 4],
}

/// Returns the `TypeCreator` by probing the file's content using pure-magic.
///
/// Must use `global()`, not `load()`: this runs once per file per directory
/// listing, and `load()` rebuilds the whole compiled database each call (~37 ms
/// in release) instead of sharing one `OnceLock` copy.
fn infer_type_creator_from_content(path: &Path) -> Option<TypeCreator> {
    // pure-magic expects a regular file; directories, FIFOs and devices can't be probed safely.
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }

    let db = magic_db::global().ok()?;
    let magic = db.first_magic_file(path).ok()?;

    match magic.mime_type() {
        "text/plain" => Some(TypeCreator { file_type: *b"TEXT", creator: *b"ttxt" }),
        "application/x-stuffit" => Some(TypeCreator { file_type: *b"SIT!", creator: *b"SIT!" }),
        // StuffIt SEA (Self-Extracting Archive): APPL type as it is a standalone executable
        "application/x-stuffit-x" => Some(TypeCreator { file_type: *b"APPL", creator: *b"aust" }),
        "application/x-dc42-floppy-image" => Some(TypeCreator { file_type: *b"dImg", creator: *b"dCpy" }),
        // PDF: type 'PDF ' (with trailing space), creator 'CARO' (Adobe Acrobat)
        "application/pdf" => Some(TypeCreator { file_type: *b"PDF ", creator: *b"CARO" }),
        // BinHex 4.0: type 'TEXT', creator 'BnHq' (BinHex utility)
        "application/mac-binhex40" => Some(TypeCreator { file_type: *b"TEXT", creator: *b"BnHq" }),
        // BinHex 1.0/2.0 (pre-4.0): same encoding family, creator 'BNHQ'
        "application/mac-binhex" => Some(TypeCreator { file_type: *b"TEXT", creator: *b"BNHQ" }),
        // Apple Disk Image (DMG/HFS raw): type/creator from magic-db !:apple ????devi
        "application/x-apple-diskimage" => Some(TypeCreator { file_type: *b"devi", creator: *b"????" }),
        // MacBinary I/II/III wrapper: type/creator from magic-db !:apple PSPTBINA
        "application/x-macbinary" => Some(TypeCreator { file_type: *b"BINA", creator: *b"PSPT" }),
        // Datafork TrueType/suitcase font
        "application/x-dfont" => Some(TypeCreator { file_type: *b"dfil", creator: *b"????" }),
        // HFS/HFS+ resource fork suitcase
        "application/x-apple-rsr" => Some(TypeCreator { file_type: *b"rsrc", creator: *b"????" }),
        // AppleWorks 3 word processor (Apple II/ProDOS)
        "application/x-appleworks3" => Some(TypeCreator { file_type: *b"AWWP", creator: *b"pdos" }),
        // JPEG: type/creator from magic-db !:apple 8BIMJPEG
        "image/jpeg" => Some(TypeCreator { file_type: *b"JPEG", creator: *b"8BIM" }),
        // PNG: no !:apple in magic-db; PNGf is the conventional Classic Mac type
        "image/png" => Some(TypeCreator { file_type: *b"PNGf", creator: *b"ogle" }),
        // PICT: type/creator from magic-db !:apple ????PICT
        "image/x-pict" => Some(TypeCreator { file_type: *b"PICT", creator: *b"ttxt" }),
        _ => None,
    }
}

/// Returns the `TypeCreator` by file extension alone, as a fallback when magic
/// byte probing fails or returns an unrecognised MIME type.
fn infer_type_creator_from_extension(path: &Path) -> Option<TypeCreator> {
    let stem = path.file_stem().and_then(|s| s.to_str());
    let ext = path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase());

    // MPW Shell conventions (creator 'MPS ')
    // .π extension: 68k MPW Tool; π.rsrc: companion resource fork file
    if ext.as_deref() == Some("π") {
        return Some(TypeCreator { file_type: *b"MPST", creator: *b"MPS " });
    }
    if ext.as_deref() == Some("rsrc") && stem.is_some_and(|s| s.ends_with(".π")) {
        return Some(TypeCreator { file_type: *b"rsrc", creator: *b"MPS " });
    }

    match ext.as_deref()? {
        "txt" => Some(TypeCreator { file_type: *b"TEXT", creator: *b"ttxt" }),
        "sit" => Some(TypeCreator { file_type: *b"SIT!", creator: *b"SIT!" }),
        "sea" => Some(TypeCreator { file_type: *b"APPL", creator: *b"aust" }),
        "img" | "dsk" => Some(TypeCreator { file_type: *b"dImg", creator: *b"dCpy" }),
        "pdf" => Some(TypeCreator { file_type: *b"PDF ", creator: *b"CARO" }),
        "hqx" => Some(TypeCreator { file_type: *b"TEXT", creator: *b"BnHq" }),
        _ => None,
    }
}

/// Read Finder Info from the platform-native metadata store.
/// Returns a zeroed `FinderInfo` if no attribute is set (does not infer from extension).
pub async fn read_finder_info(path: &Path) -> std::io::Result<FinderInfo> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        #[cfg(unix)]
        {
            match xattr::get(&path, FINDER_INFO_XATTR) {
                Ok(Some(data)) if data.len() >= 32 => {
                    Ok(FinderInfo::from(<[u8; 32]>::try_from(&data[0..32]).unwrap()))
                }
                Ok(_) => Ok(FinderInfo::default()),
                Err(e) => Err(e),
            }
        }
        #[cfg(windows)]
        {
            let stream_path = format!("{}:{}", path.display(), FINDER_INFO_STREAM);
            match std::fs::read(&stream_path) {
                Ok(data) if data.len() >= 32 => {
                    Ok(FinderInfo::from(<[u8; 32]>::try_from(&data[0..32]).unwrap()))
                }
                Ok(_) => Ok(FinderInfo::default()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FinderInfo::default()),
                Err(e) => Err(e),
            }
        }
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Write Finder Info to the platform-native metadata store.
pub async fn write_finder_info(path: &Path, info: &FinderInfo) -> std::io::Result<()> {
    let raw: [u8; 32] = (*info).into();
    let path = path.to_path_buf();
    #[cfg(unix)]
    tokio::task::spawn_blocking(move || xattr::set(&path, FINDER_INFO_XATTR, &raw))
        .await
        .map_err(std::io::Error::other)??;
    #[cfg(windows)]
    {
        let stream_path = format!("{}:{}", path.display(), FINDER_INFO_STREAM);
        tokio::fs::write(&stream_path, &raw).await?;
    }
    Ok(())
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct Node {
    pub id: u32,
    pub parent_id: u32,
    pub name: String,
    pub is_dir: bool,
    pub path: PathBuf,
    pub data_fork: Option<tokio::fs::File>,
    pub resource_fork: Option<tokio::fs::File>,
}

impl Node {
    pub async fn open_data_fork(&mut self, absolute_path: &PathBuf) -> std::io::Result<()> {
        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(absolute_path)
            .await?;
        self.data_fork = Some(file);
        Ok(())
    }

    pub async fn close_data_fork(&mut self) {
        if let Some(file) = self.data_fork.take() {
            let _ = file.sync_data().await;
        }
    }

    pub async fn open_resource_fork(&mut self, path: &Path) -> std::io::Result<()> {
        // Native macOS named-fork paths (`<file>/..namedfork/rsrc`) always exist
        // for any file and can't have their parent directory created.
        if !is_native_resource_fork_path(path)
            && let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .await?;
        self.resource_fork = Some(file);
        Ok(())
    }

    pub async fn close_resource_fork(&mut self) {
        if let Some(file) = self.resource_fork.take() {
            let _ = file.sync_data().await;
        }
    }

    /// Read Finder Info from the platform-native metadata store. If none is
    /// set, infers type/creator from the file's content (or extension) for
    /// this response only — not written back, since this is called from
    /// read-only ops like FPGetFileParms/FPEnumerate and persisting a guess
    /// there would mutate files as a side effect of listing them.
    pub async fn get_finder_info(&self, volume_root: &Path) -> FinderInfo {
        let absolute_path = volume_root.join(&self.path);
        let stored = read_finder_info(&absolute_path).await.unwrap_or_default();

        if stored == FinderInfo::default() && !self.is_dir {
            let abs = absolute_path.clone();
            let maybe_tc = tokio::task::spawn_blocking(move || {
                infer_type_creator_from_content(&abs)
                    .or_else(|| infer_type_creator_from_extension(&abs))
            })
                .await
                .unwrap_or(None);
            if let Some(tc) = maybe_tc {
                return FinderInfo {
                    file_type: tc.file_type,
                    creator: tc.creator,
                    ..Default::default()
                };
            }
        }

        stored
    }

    /// Write Finder Info to the platform-native metadata store.
    pub async fn set_finder_info(&self, volume_root: &Path, info: &FinderInfo) -> Result<(), AfpError> {
        write_finder_info(&volume_root.join(&self.path), info).await.map_err(|e| {
            error!("Failed to set Finder Info for {:?}: {:?}", self.path, e);
            AfpError::AccessDenied
        })
    }

    /// Get AFP file/dir attributes derived from the Finder Info xattr.
    /// Bit 0 (Invisible) maps to fdFlags bit 14 (kIsInvisible, 0x4000).
    pub async fn get_attributes(&self, volume_root: &Path) -> u16 {
        let finder_info = self.get_finder_info(volume_root).await;
        if finder_info.flags.contains(FinderFlags::IS_INVISIBLE) { 0x0001 } else { 0 }
    }

    /// Set AFP Attributes by updating Finder Info (e.g. Invisible bit)
    pub async fn set_attributes(&self, volume_root: &Path, attributes: u16) -> Result<(), AfpError> {
        let mut finder_info = self.get_finder_info(volume_root).await;
        // AFP Attribute Invisible (Bit 0) -> kIsInvisible (Bit 14)
        if (attributes & 0x0001) != 0 {
            finder_info.flags |= FinderFlags::IS_INVISIBLE;
        } else {
            finder_info.flags &= !FinderFlags::IS_INVISIBLE;
        }
        self.set_finder_info(volume_root, &finder_info).await
    }

    /// Process file parameter bitmap and write response to output buffer.
    /// Returns the number of bytes written.
    pub async fn get_file_parms_resp(
        &self,
        volume_root: &Path,
        bitmap: FPFileBitmap,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let mut offset = 0;
        let mut variable_len_offset = 0;

        let full_path = volume_root.join(&self.path);
        let metadata = tokio::fs::metadata(&full_path)
            .await
            .map_err(|_| AfpError::ObjectNotFound)?;

        // ATTRIBUTES, FINDER_INFO and PRODOS_INFO all come from the same Finder Info
        // blob, and reading it can fall back to content-based type inference, so
        // fetch it at most once and only when one of the three is actually asked for.
        let finder_info = if bitmap.intersects(
            FPFileBitmap::ATTRIBUTES | FPFileBitmap::FINDER_INFO | FPFileBitmap::PRODOS_INFO,
        ) {
            Some(self.get_finder_info(volume_root).await)
        } else {
            None
        };

        if bitmap.contains(FPFileBitmap::ATTRIBUTES) {
            let invisible = finder_info
                .as_ref()
                .is_some_and(|fi| fi.flags.contains(FinderFlags::IS_INVISIBLE));
            let attributes: u16 = if invisible { 0x0001 } else { 0 };
            output[offset..offset + 2].copy_from_slice(&attributes.to_be_bytes());
            offset += 2;
        }

        if bitmap.contains(FPFileBitmap::PARENT_DIR_ID) {
            output[offset..offset + 4].copy_from_slice(&self.parent_id.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::CREATE_DATE) {
            let created_at_bytes = time_to_afp(creation_time(&metadata)).to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&created_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::MODIFICATION_DATE) {
            let modified = metadata.modified().unwrap_or_else(|_| creation_time(&metadata));
            let modified_at_bytes = time_to_afp(modified).to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&modified_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::BACKUP_DATE) {
            output[offset..offset + 4].copy_from_slice(&crate::AFP_DATE_NEVER.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::FINDER_INFO) {
            let raw: [u8; 32] = finder_info.unwrap_or_default().into();
            output[offset..offset + 32].copy_from_slice(&raw);
            offset += 32;
        }

        if bitmap.contains(FPFileBitmap::LONG_NAME) {
            let mut long_name_offset = bitmap.long_name_offset();
            output[offset..offset + 2].copy_from_slice(&(long_name_offset as u16).to_be_bytes());
            offset += 2;

            let encoded_name = mangle_name(&self.name);
            let name_len = encoded_name.len();
            output[long_name_offset] = name_len as u8;
            long_name_offset += 1;
            output[long_name_offset..long_name_offset + name_len]
                .copy_from_slice(&encoded_name);

            variable_len_offset += name_len + 1;
        }

        if bitmap.contains(FPFileBitmap::SHORT_NAME) {
            // No short name to offer, and an offset of 0 is how a server says so.
            // The two bytes still have to be here or the fields after them shift.
            output[offset..offset + 2].fill(0);
            offset += 2;
        }

        if bitmap.contains(FPFileBitmap::FILE_NUMBER) {
            output[offset..offset + 4].copy_from_slice(&self.id.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::DATA_FORK_LENGTH) {
            let data_len = clamp_len_u32(metadata.len(), "data fork length", &self.path);
            output[offset..offset + 4].copy_from_slice(&data_len.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::RESOURCE_FORK_LENGTH) {
            let (_, rsrc_len) = resolve_resource_fork_path(volume_root, &self.path).await;
            output[offset..offset + 4].copy_from_slice(&rsrc_len.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPFileBitmap::PRODOS_INFO) {
            let prodos = ProdosInfo::from_finder_info(&finder_info.unwrap_or_default());
            output[offset..offset + PRODOS_INFO_LEN].copy_from_slice(&prodos.to_bytes());
            offset += PRODOS_INFO_LEN;
        }

        Ok(offset + variable_len_offset)
    }
}

pub struct Volume {
    /// Name of the volume as it appears on the network
    name: String,
    /// Path to the volume on the local filesystem
    path: PathBuf,
    /// Time this volume was created at. TODO: Actually get this from the filesystem
    created_at: u32,
    /// The ID of this volume. This is used for all AFP requests to identify this volume.
    volume_id: u16,
    nodes: HashMap<u32, Node>,
    path_to_id: HashMap<PathBuf, u32>,
    next_id: u32,
    fork_ref_to_node_id: HashMap<u16, (u32, ForkType)>,
    /// FPOpenFork access mode per fork_ref_num, used to reject writes to a
    /// read-only fork. 0 means the client left it unspecified (writes allowed).
    fork_access: HashMap<u16, u16>,
    /// Current file offset per fork_ref_num, letting sequential reads and writes
    /// skip the `seek` before each operation. Purely an optimisation: a missing
    /// entry just means we seek, and I/O errors clear it so the next operation
    /// re-seeks from a known state.
    fork_pos: HashMap<u16, u64>,
    /// Forks written since their last sync, as (node_id, fork_type). FPFlush syncs
    /// only these rather than every open fork, so a flush after a read-only
    /// traversal costs nothing.
    dirty_forks: std::collections::HashSet<(u32, ForkType)>,
    next_fork_ref_num: u16,
    /// Tracks byte-range locks per fork. Key is fork_ref_num, value is a vector of (offset, length) tuples
    fork_locks: HashMap<u16, Vec<(u64, u64)>>,
    /// Per-directory snapshot of sorted `(name, is_dir)` for FPEnumerate. Built on
    /// the first page of a listing (start_index==1) and reused for continuation
    /// pages, so paging is O(n) rather than O(n²) and stays consistent across pages.
    /// Cleared on any structural mutation in this session.
    enum_cache: HashMap<u32, Vec<(String, bool)>>,
    desktop_database: crate::afp::DesktopDatabase,
    mangle_tree: sled::Tree,
}

/// AFP FPOpenFork access-mode bit granting write permission.
const AFP_ACCESS_WRITE: u16 = 0x0002;

/// Clamp a 64-bit byte length to the u32 field width used by AFP 2.x, logging
/// once if the file is genuinely larger than 4 GiB so the truncation isn't silent.
fn clamp_len_u32(len: u64, what: &str, path: &Path) -> u32 {
    if len > u32::MAX as u64 {
        tracing::warn!(
            "{what} of {:?} is {len} bytes, exceeds the AFP 2.x 4 GiB limit; reporting {}",
            path, u32::MAX
        );
        u32::MAX
    } else {
        len as u32
    }
}

/// Take the next `N` bytes of a packed parameter block and advance `offset`.
///
/// A client is free to send a bitmap describing more parameters than the block it
/// actually sent, so this returns `ParamError` rather than indexing past the end
/// and panicking the session.
fn take_param<'a, const N: usize>(
    data: &'a [u8],
    offset: &mut usize,
) -> Result<&'a [u8; N], AfpError> {
    let end = offset.checked_add(N).ok_or(AfpError::ParamError)?;
    let field = data
        .get(*offset..end)
        .and_then(|field| field.try_into().ok())
        .ok_or(AfpError::ParamError)?;
    *offset = end;
    Ok(field)
}

/// Best-effort creation time: some filesystems/platforms don't record btime and
/// return an error from `created()`. Fall back to mtime, then the Unix epoch,
/// rather than panicking the session.
fn creation_time(metadata: &std::fs::Metadata) -> SystemTime {
    metadata
        .created()
        .or_else(|_| metadata.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Returns the path to the resource fork sidecar for a given file.
/// e.g. volume_root=`/vol`, relative_path=`atestdir/myfile`
///   → `/vol/.tailtalk/rsrc/atestdir/myfile`
pub fn rsrc_path(volume_root: &Path, relative_path: &Path) -> PathBuf {
    volume_root
        .join(".tailtalk")
        .join("rsrc")
        .join(relative_path)
}

/// True if `path` ends in `<file>/..namedfork/rsrc`, the macOS-native path
/// for accessing a file's resource fork.
fn is_native_resource_fork_path(path: &Path) -> bool {
    path.components()
        .any(|c| c.as_os_str() == std::ffi::OsStr::new("..namedfork"))
}

/// Resolves the resource fork path for a file, returning the path and its current length.
///
/// On macOS: prefers the native named-fork (`<file>/..namedfork/rsrc`) if non-empty,
/// then falls back to the `.tailtalk/rsrc/<path>` sidecar if non-empty, then returns
/// the native fork path with length 0 (so new writes land in the native fork).
///
/// On other platforms: prefers the sidecar if non-empty, otherwise returns the sidecar
/// path with length 0.
async fn resolve_resource_fork_path(volume_root: &Path, relative_path: &Path) -> (PathBuf, u32) {
    #[cfg(target_os = "macos")]
    {
        let native = volume_root
            .join(relative_path)
            .join("..namedfork")
            .join("rsrc");
        if let Ok(meta) = tokio::fs::metadata(&native).await
            && meta.len() > 0
        {
            return (native, clamp_len_u32(meta.len(), "resource fork length", relative_path));
        }
        let sidecar = rsrc_path(volume_root, relative_path);
        if let Ok(meta) = tokio::fs::metadata(&sidecar).await
            && meta.len() > 0
        {
            return (sidecar, clamp_len_u32(meta.len(), "resource fork length", relative_path));
        }
        (native, 0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let sidecar = rsrc_path(volume_root, relative_path);
        if let Ok(meta) = tokio::fs::metadata(&sidecar).await
            && meta.len() > 0
        {
            return (sidecar, clamp_len_u32(meta.len(), "resource fork length", relative_path));
        }
        (sidecar, 0)
    }
}

/// Classic Mac OS's magic filename for a folder's custom icon. Finder creates
/// it with this exact spelling, raw carriage return included — which NTFS
/// rejects as a filename character, so Windows needs an on-disk alias (see
/// `icon_cr_on_disk_name`); macOS/Linux round-trip the literal name fine.
pub const ICON_CR_NAME: &str = "Icon\r";

/// On-disk filename to use in place of [`ICON_CR_NAME`]: a Windows-safe alias
/// there, the literal name everywhere else.
pub fn icon_cr_on_disk_name() -> &'static str {
    #[cfg(windows)]
    {
        "Icon%0D"
    }
    #[cfg(not(windows))]
    {
        ICON_CR_NAME
    }
}

/// Converts a single AFP-visible filename component to its on-disk POSIX
/// form: aliases `Icon\r` per [`icon_cr_on_disk_name`], otherwise maps AFP's
/// literal '/' to POSIX ':'.
fn afp_name_to_posix_component(name: &str) -> String {
    if name == ICON_CR_NAME {
        icon_cr_on_disk_name().to_string()
    } else {
        name.replace('/', ":")
    }
}

/// Converts an AFP path string to a POSIX PathBuf.
///
/// AFP uses ':' as the path separator and allows '/' as a literal character in filenames.
/// POSIX uses '/' as the path separator and allows ':' in filenames.
/// macOS HFS+/APFS maps POSIX ':' ↔ Mac '/'.
pub(super) fn afp_path_to_posix(afp_path: &str) -> PathBuf {
    let mut result = PathBuf::new();
    for component in afp_path.split(':') {
        if component.is_empty() {
            continue;
        }
        // AFP has no "."/".." path semantics — a client sending them is trying to
        // escape the volume root. Drop them so a later `join` can't traverse upward.
        // This is the single choke point every client path passes through, so all
        // callers (including create_file/create_dir, which don't go via resolve_node)
        // inherit the protection.
        if component == "." || component == ".." {
            continue;
        }
        result.push(afp_name_to_posix_component(component));
    }
    result
}

/// Converts a POSIX filename to the AFP name sent to Mac clients.
/// Reverses the Icon\r alias, and maps POSIX ':' back to '/'.
fn posix_name_to_afp(name: &str) -> String {
    if name == icon_cr_on_disk_name() {
        ICON_CR_NAME.to_string()
    } else {
        name.replace(':', "/")
    }
}

/// If `afp_name` encodes to more than AFP2_MAX_NAME_LEN MacRoman bytes, registers the
/// mangled → posix_name mapping in the sled tree so `resolve_node` can reverse it.
fn register_mangle_if_needed(tree: &sled::Tree, afp_name: &str, posix_name: &str) {
    let (encoded, _, _) = MACINTOSH.encode(afp_name);
    if encoded.len() > AFP2_MAX_NAME_LEN {
        let mangled = mangle_name(afp_name);
        let mangled_str = String::from_utf8_lossy(&mangled);
        tracing::debug!(
            "mangle: registering {:?} -> {:?} (key={:?})",
            afp_name, posix_name, mangled_str
        );
        if let Err(e) = tree.insert(mangled, posix_name.as_bytes()) {
            tracing::error!("Failed to register mangle entry for {:?}: {}", posix_name, e);
        }
    }
}

/// Returns true if `path` represents an AFP empty path — either a zero-length OS string
/// or one composed entirely of null bytes (the AFP wire encoding for "this node itself").
pub(super) fn afp_path_is_empty(path: &Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .as_os_str()
            .to_str()
            .is_some_and(|s| s.chars().all(|c| c == '\0'))
}

impl Volume {
    pub async fn new(name: String, path: PathBuf, volume_id: u16, db: sled::Db) -> Self {
        let created_at = time_to_afp(SystemTime::now());
        let desktop_database = crate::afp::DesktopDatabase::from_db(db, 1)
            .expect("failed to open AFP desktop database");
        let mangle_tree = desktop_database.mangle_names.clone();
        let mut new_self = Self {
            name,
            path,
            created_at,
            volume_id,
            nodes: HashMap::new(),
            path_to_id: HashMap::new(),
            next_id: 3, // Start IDs at 3 (1=Parent of Root, 2=Root)
            fork_ref_to_node_id: HashMap::new(),
            fork_access: HashMap::new(),
            fork_pos: HashMap::new(),
            dirty_forks: std::collections::HashSet::new(),
            next_fork_ref_num: 1,
            fork_locks: HashMap::new(),
            enum_cache: HashMap::new(),
            desktop_database,
            mangle_tree,
        };

        // Initialize Vol Node (Parent of Root)
        let vol_node = Node {
            id: 1,
            parent_id: 1, // Doesn't matter
            name: new_self.name.clone(),
            is_dir: true,
            path: PathBuf::new(),
            data_fork: None,
            resource_fork: None,
        };
        new_self.nodes.insert(1, vol_node);

        // Initialize root node
        // ID 2 is the root of the volume. Parent is 1.
        let root_node = Node {
            id: 2,
            parent_id: 1,
            name: new_self.name.clone(),
            is_dir: true,
            path: PathBuf::new(),
            data_fork: None,
            resource_fork: None,
        };
        new_self.nodes.insert(2, root_node);
        new_self.path_to_id.insert(PathBuf::new(), 2);

        // Ensure .tailtalk exists so the root offspring count is never zero at mount time.
        let _ = tokio::fs::create_dir_all(new_self.path.join(".tailtalk")).await;

        new_self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn get_node_path(&self, id: u32) -> Option<PathBuf> {
        self.nodes.get(&id).map(|node| node.path.clone())
    }

    pub fn path_to_id(&self) -> &HashMap<PathBuf, u32> {
        &self.path_to_id
    }

    pub fn nodes_mut(&mut self) -> &mut HashMap<u32, Node> {
        &mut self.nodes
    }

    /// Resolve a Node ID from a Directory ID and relative path name.
    /// An empty or all-null path is the AFP identity case: returns directory_id itself.
    /// ID 1 is the virtual parent-of-root and is handled specially per the AFP spec.
    pub fn resolve_node(&self, directory_id: u32, path_name: &Path) -> Result<u32, AfpError> {
        let directory_id = if directory_id == 0 { 2 } else { directory_id };
        let is_empty = afp_path_is_empty(path_name);

        // ID 1 is the virtual parent-of-root, not a real filesystem node.
        if directory_id == 1 {
            if is_empty {
                return Ok(1);
            }
            if path_name == Path::new(&self.name) {
                return Ok(2);
            }
            info!(
                "resolve_node failed (dir_id=1): path={:?} != volume_name={:?}",
                path_name, self.name
            );
            return Err(AfpError::ObjectNotFound);
        }

        // Empty path means "the directory itself" in AFP.
        if is_empty {
            return if self.nodes.contains_key(&directory_id) {
                Ok(directory_id)
            } else {
                info!(
                    "resolve_node failed (empty path): dir_id={} not found",
                    directory_id
                );
                Err(AfpError::ObjectNotFound)
            };
        }

        let base_path = self.get_node_path(directory_id).ok_or_else(|| {
            info!(
                "resolve_node failed: base dir_id={} not found",
                directory_id
            );
            AfpError::ObjectNotFound
        })?;
        let full_path = base_path.join(path_name);

        if let Some(&id) = self.path_to_id.get(&full_path) {
            return Ok(id);
        }

        // Direct lookup missed — try to unmangle each path component via the persistent table.
        {
            let mut resolved = PathBuf::new();
            let mut had_match = false;
            for comp in path_name.components() {
                let s = comp.as_os_str().to_string_lossy();
                let (mac_bytes, _, _) = MACINTOSH.encode(s.as_ref());
                tracing::debug!(
                    "mangle: looking up component {:?} ({} MacRoman bytes)",
                    s, mac_bytes.len()
                );
                if let Ok(Some(original)) = self.mangle_tree.get(mac_bytes.as_ref())
                    && let Ok(original_str) = std::str::from_utf8(&original)
                {
                    tracing::debug!("mangle: hit — {:?} -> {:?}", s, original_str);
                    resolved.push(original_str);
                    had_match = true;
                    continue;
                }
                tracing::debug!("mangle: miss for {:?}", s);
                resolved.push(s.as_ref());
            }
            if had_match {
                let unmangled_path = base_path.join(&resolved);
                if let Some(&id) = self.path_to_id.get(&unmangled_path) {
                    return Ok(id);
                }
                info!(
                    "mangle: unmangled to {:?} but path not in path_to_id (dir populated?)",
                    unmangled_path
                );
            }
        }

        // Dump the full mangle table — only pay the sled scan cost when debug logging is active.
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!("mangle: table contents at lookup failure:");
            for entry in self.mangle_tree.iter().filter_map(|r| r.ok()) {
                let key = String::from_utf8_lossy(&entry.0);
                let val = String::from_utf8_lossy(&entry.1);
                tracing::debug!("  {:?} -> {:?}", key, val);
            }
        }

        info!(
            "resolve_node failed: dir_id={}, path={:?} (resolved to {:?}) not found",
            directory_id, path_name, full_path
        );
        Err(AfpError::ObjectNotFound)
    }

    /// Get unified parameters for a node (file or directory).
    /// Returns (is_dir, bytes_written)
    pub async fn get_node_parms(
        &self,
        node_id: u32,
        file_bitmap: FPFileBitmap,
        dir_bitmap: FPDirectoryBitmap,
        output: &mut [u8],
    ) -> Result<(bool, usize), AfpError> {
        let node = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?;
        let mut offset = 0;

        if node.is_dir {
            offset += self
                .get_directory_parms_resp(dir_bitmap, &node.path, output)
                .await?;
            Ok((true, offset))
        } else {
            offset += self
                .get_file_parms_resp(file_bitmap, &node.path, output)
                .await?;
            Ok((false, offset))
        }
    }

    /// Set parameters for a node (file or directory).
    pub async fn set_node_parms(
        &mut self,
        node_id: u32,
        file_bitmap: FPFileBitmap,
        dir_bitmap: FPDirectoryBitmap,
        data: &[u8],
    ) -> Result<(), AfpError> {
        if node_id == 1 {
            return Err(AfpError::ObjectNotFound);
        }

        // We need volume_root for xattr operations
        let volume_root = self.path.clone();

        // Find node
        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(AfpError::ObjectNotFound)?;

        let is_dir = node.is_dir;
        let mut offset = 0;

        // Parameters arrive packed in bit order, so every branch below has to
        // advance the cursor by its parameter's width even when the value is
        // ignored. One that doesn't leaves the fields after it misaligned.
        //
        // The parameters we apply sit at the same bit position in both bitmaps,
        // so `wants` asks whichever one applies to this node.
        let wants = |file: FPFileBitmap, dir: FPDirectoryBitmap| {
            if is_dir {
                dir_bitmap.contains(dir)
            } else {
                file_bitmap.contains(file)
            }
        };

        // Bit 0: Attributes (2 bytes)
        if wants(FPFileBitmap::ATTRIBUTES, FPDirectoryBitmap::ATTRIBUTES) {
            let attributes = u16::from_be_bytes(*take_param::<2>(data, &mut offset)?);
            node.set_attributes(&volume_root, attributes).await?;
        }

        // Bits 2, 3 and 4: the create, modification and backup dates (4 bytes
        // each). Stepped over, not applied.
        for (file, dir) in [
            (FPFileBitmap::CREATE_DATE, FPDirectoryBitmap::CREATE_DATE),
            (FPFileBitmap::MODIFICATION_DATE, FPDirectoryBitmap::MODIFICATION_DATE),
            (FPFileBitmap::BACKUP_DATE, FPDirectoryBitmap::BACKUP_DATE),
        ] {
            if wants(file, dir) {
                take_param::<4>(data, &mut offset)?;
            }
        }

        // Bit 5: Finder Info (32 bytes)
        if wants(FPFileBitmap::FINDER_INFO, FPDirectoryBitmap::FINDER_INFO) {
            let raw = *take_param::<32>(data, &mut offset)?;
            node.set_finder_info(&volume_root, &FinderInfo::from(raw)).await?;
        }

        // Bits 10, 11 and 12: Owner ID, Group ID and Access Rights (4 bytes each).
        // Directory-only, and we don't apply them, but they sit between Finder Info
        // and ProDOS Info so they still have to be stepped over.
        if is_dir {
            for bit in [
                FPDirectoryBitmap::OWNER_ID,
                FPDirectoryBitmap::GROUP_ID,
                FPDirectoryBitmap::ACCESS_RIGHTS,
            ] {
                if dir_bitmap.contains(bit) {
                    take_param::<4>(data, &mut offset)?;
                }
            }
        }

        // Bit 13: ProDOS Info (6 bytes)
        if wants(FPFileBitmap::PRODOS_INFO, FPDirectoryBitmap::PRODOS_INFO) {
            let prodos = ProdosInfo::from_bytes(*take_param::<PRODOS_INFO_LEN>(data, &mut offset)?);

            if is_dir {
                // A directory's file type is always $0F, and chapter 13 asks for
                // afpAccessDenied on any attempt to change it. The aux type is
                // unrestricted, and we have nowhere to keep it, so it is dropped.
                if prodos.file_type != ProdosInfo::DIRECTORY.file_type {
                    return Err(AfpError::AccessDenied);
                }
            } else {
                // Setting ProDOS Info without Finder Info has to derive the Finder
                // side. This runs after the Finder Info branch, so a client sending
                // both gets the ProDOS type and creator and keeps the flags.
                let current = node.get_finder_info(&volume_root).await;
                node.set_finder_info(&volume_root, &prodos.to_finder_info(&current))
                    .await?;
            }
        }

        Ok(())
    }

    pub async fn create_dir(
        &mut self,
        directory_id: u32,
        path_name: PathBuf,
    ) -> Result<u32, AfpError> {
        // Find the parent directory node
        let parent_node = self
            .nodes
            .get(&directory_id)
            .ok_or(AfpError::ObjectNotFound)?;

        // Construct the full relative path from the parent's path
        let full_relative_path = parent_node.path.join(&path_name);
        let absolute_path = self.path.join(&full_relative_path);

        tracing::info!("Creating directory: {:?}", absolute_path);
        // Create the directory on the filesystem if it doesn't exist
        if !absolute_path.exists() {
            tokio::fs::create_dir(&absolute_path).await.map_err(|e| {
                error!("Failed to create directory: {:?}", e);
                AfpError::AccessDenied
            })?;
        }

        // Check if we already have an ID for this path
        if let Some(&id) = self.path_to_id.get(&full_relative_path) {
            return Ok(id);
        }

        // Create a new node for this directory
        let new_id = self.next_id;
        self.next_id += 1;

        let on_disk_name = path_name
            .file_name()
            .ok_or(AfpError::ObjectNotFound)?
            .to_string_lossy()
            .into_owned();
        let afp_name = posix_name_to_afp(&on_disk_name);

        let node = Node {
            id: new_id,
            parent_id: directory_id,
            name: afp_name.clone(),
            is_dir: true,
            path: full_relative_path.clone(),
            data_fork: None,
            resource_fork: None,
        };

        self.nodes.insert(new_id, node);
        self.path_to_id.insert(full_relative_path, new_id);
        register_mangle_if_needed(&self.mangle_tree, &afp_name, &on_disk_name);
        self.enum_cache.clear();

        Ok(new_id)
    }

    pub async fn create_file(
        &mut self,
        create_flag: CreateFlag,
        directory_id: u32,
        relative_path: PathBuf,
    ) -> Result<u32, AfpError> {
        let parent_node = self
            .nodes
            .get(&directory_id)
            .ok_or(AfpError::ObjectNotFound)?;
        let full_relative_path = parent_node.path.join(relative_path);
        let absolute_path = self.path.join(&full_relative_path);
        let exists = absolute_path.exists();

        match create_flag {
            CreateFlag::Soft => {
                if exists {
                    return Err(AfpError::ObjectExists);
                }
            }
            CreateFlag::Hard => {
                if exists {
                    tokio::fs::remove_file(&absolute_path).await.map_err(|e| {
                        error!("Failed to remove file: {:?}", e);
                        AfpError::AccessDenied
                    })?;
                }
            }
        }

        // Create the file on disk
        tokio::fs::File::create(&absolute_path).await.map_err(|e| {
            error!("Failed to create file {:?}: {:?}", absolute_path, e);
            AfpError::AccessDenied
        })?;

        let new_id = self.next_id;
        self.next_id += 1;

        let on_disk_name = full_relative_path
            .file_name()
            .ok_or(AfpError::ObjectNotFound)?
            .to_string_lossy()
            .into_owned();
        let afp_name = posix_name_to_afp(&on_disk_name);

        let node = Node {
            id: new_id,
            parent_id: directory_id,
            name: afp_name.clone(),
            is_dir: false,
            path: full_relative_path.clone(),
            data_fork: None,
            resource_fork: None,
        };

        self.nodes.insert(new_id, node);
        self.path_to_id.insert(full_relative_path, new_id);
        // A newly created long name must be reversible immediately, without
        // waiting for a restart to re-walk the tree.
        register_mangle_if_needed(&self.mangle_tree, &afp_name, &on_disk_name);
        self.enum_cache.clear();

        Ok(new_id)
    }

    /// Walk the directory (volume root or specified path) and generate IDs for all files and folders.
    pub async fn walk_dir(&mut self, relative_path: PathBuf) -> std::io::Result<()> {
        let full_path = self.path.join(&relative_path);

        // Ensure the start path has an ID (if it's root, it was init in new(), otherwise lookup)
        let mut start_id = 2; // Default to root
        if let Some(&id) = self.path_to_id.get(&relative_path) {
            start_id = id;
        }

        // Stack contains (current_full_path, current_node_id)
        let mut stack = vec![(full_path, start_id)];

        while let Some((current_dir, parent_id)) = stack.pop() {
            let mut read_dir = tokio::fs::read_dir(&current_dir).await?;
            while let Some(entry) = read_dir.next_entry().await? {
                let name = entry.file_name().to_string_lossy().to_string();
                let file_type = entry.file_type().await?;
                if is_hidden_entry(&name, file_type) {
                    continue;
                }

                let entry_path = entry.path();
                // Get path relative to volume root
                if let Ok(rel_path) = entry_path.strip_prefix(&self.path) {
                    let rel_path_buf = rel_path.to_path_buf();

                    let new_id = self.next_id;
                    self.next_id += 1;

                    let is_dir = file_type.is_dir();

                    let node = Node {
                        id: new_id,
                        parent_id,
                        name: posix_name_to_afp(&entry.file_name().to_string_lossy()),
                        is_dir,
                        path: rel_path_buf.clone(),
                        data_fork: None,
                        resource_fork: None,
                    };

                    self.nodes.insert(new_id, node);
                    self.path_to_id.insert(rel_path_buf, new_id);

                    {
                        let afp_name = posix_name_to_afp(&entry.file_name().to_string_lossy());
                        register_mangle_if_needed(&self.mangle_tree, &afp_name, &entry.file_name().to_string_lossy());
                    }

                    if is_dir {
                        stack.push((entry_path, new_id));
                    }
                }
            }
        }

        Ok(())
    }

    /// Populate just the immediate children of `dir_id` from the filesystem.
    /// Nodes that are already registered are skipped. Subdirectory contents are
    /// not walked — they will be populated on demand when the client drills in.
    pub async fn ensure_dir_populated(&mut self, dir_id: u32) -> std::io::Result<()> {
        let dir_path = {
            let node = self.nodes.get(&dir_id).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "dir not found")
            })?;
            node.path.clone()
        };

        let full_path = self.path.join(&dir_path);
        let mut read_dir = tokio::fs::read_dir(&full_path).await?;

        while let Some(entry) = read_dir.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            let file_type = entry.file_type().await?;
            if is_hidden_entry(&name, file_type) {
                continue;
            }
            let rel_path = dir_path.join(&name);
            if self.path_to_id.contains_key(&rel_path) {
                continue;
            }
            let is_dir = file_type.is_dir();
            let new_id = self.next_id;
            self.next_id += 1;
            self.nodes.insert(
                new_id,
                Node {
                    id: new_id,
                    parent_id: dir_id,
                    name: posix_name_to_afp(&name),
                    is_dir,
                    path: rel_path.clone(),
                    data_fork: None,
                    resource_fork: None,
                },
            );
            self.path_to_id.insert(rel_path, new_id);

            {
                let afp_name = posix_name_to_afp(&name);
                register_mangle_if_needed(&self.mangle_tree, &afp_name, &name);
            }
        }

        Ok(())
    }

    /// Like `resolve_node` but will populate an un-walked directory on cache miss
    /// before retrying, so clients can navigate into directories that haven't been
    /// enumerated yet without getting a spurious ObjectNotFound.
    pub async fn resolve_node_lazy(
        &mut self,
        directory_id: u32,
        path_name: &Path,
    ) -> Result<u32, AfpError> {
        if let Ok(id) = self.resolve_node(directory_id, path_name) {
            return Ok(id);
        }
        let dir_id = if directory_id == 0 { 2 } else { directory_id };
        // Only populate real nodes (ID 1 is the synthetic parent-of-root).
        if dir_id >= 2 && !afp_path_is_empty(path_name) {
            let _ = self.ensure_dir_populated(dir_id).await;
        }
        self.resolve_node(directory_id, path_name)
    }

    /// Get volume parameters for FPGetVolParms
    /// Returns the attributes flags for AFP. Currently only bit 0 is relevant, which signifies if
    /// this volume is read-only or not.
    // TODO: Currently hard coded to 0 (read/write)
    pub fn get_attributes(&self) -> u16 {
        0
    }

    /// Returns the creation time of the volume as a 32-bit AFP date-time.
    pub fn get_created_at(&self) -> u32 {
        self.created_at
    }

    /// Returns the last modified time of the volume as a 32-bit AFP date-time.
    pub async fn get_modified_at(&self) -> u32 {
        tokio::fs::metadata(&self.path)
            .await
            .and_then(|m| m.modified())
            .map(time_to_afp)
            .unwrap_or(self.created_at)
    }

    /// Returns the backup time of the volume as a 32-bit AFP date-time. We never
    /// back anything up, so this is always the "never backed up" sentinel.
    pub fn get_backup_at(&self) -> u32 {
        crate::AFP_DATE_NEVER
    }

    /// Returns the assigned volume ID. This ID is used for all AFP requests to identify this volume.
    pub fn get_volume_id(&self) -> u16 {
        self.volume_id
    }

    /// Returns the current free bytes as a 32-bit value.
    /// TODO: Set this to some sane value. 4GiB is the limit for AFP 2.1 and earlier, which we want
    /// to support.
    pub fn get_bytes_free(&self) -> u32 {
        (i32::MAX / 2) as u32
    }

    pub fn get_bytes_total(&self) -> u32 {
        (i32::MAX / 2) as u32
    }

    /// Returns an FPVolume struct with the current volume information.
    pub fn get_fp_volume(&self) -> FPVolume {
        FPVolume {
            has_password: false,
            has_config_info: false,
            name: self.name.clone().into(),
        }
    }

    /// Given a bitmap request from a client, will generate a packed response in the output.
    /// On success returns the number of bytes written to the output buffer.
    /// # Error
    /// Returns an error if the output buffer is too small to hold the response.
    pub async fn get_bitmap_resp(
        &self,
        bitmap: FPVolumeBitmap,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let mut offset = 0;

        output[offset..offset + 2].copy_from_slice(&bitmap.bits().to_be_bytes());
        offset += 2;

        if bitmap.contains(FPVolumeBitmap::ATTRIBUTES) {
            let attr_bytes = self.get_attributes().to_be_bytes();
            output[offset..offset + 2].copy_from_slice(&attr_bytes);
            offset += 2;
        }

        if bitmap.contains(FPVolumeBitmap::SIGNATURE) {
            let signature_bytes = (VolumeSignature::FixedDirectoryID as u16).to_be_bytes();
            output[offset..offset + 2].copy_from_slice(&signature_bytes);
            offset += 2;
        }

        if bitmap.contains(FPVolumeBitmap::CREATION_DATE) {
            let created_at_bytes = self.get_created_at().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&created_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPVolumeBitmap::MODIFICATION_DATE) {
            let modified_at_bytes = self.get_modified_at().await.to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&modified_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPVolumeBitmap::BACKUP_DATE) {
            let backup_at_bytes = self.get_backup_at().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&backup_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPVolumeBitmap::VOLUME_ID) {
            let volume_id_bytes = self.get_volume_id().to_be_bytes();
            output[offset..offset + 2].copy_from_slice(&volume_id_bytes);
            offset += 2;
        }

        if bitmap.contains(FPVolumeBitmap::BYTES_FREE) {
            let bytes_free_bytes = self.get_bytes_free().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&bytes_free_bytes);
            offset += 4;
        }

        if bitmap.contains(FPVolumeBitmap::BYTES_TOTAL) {
            let bytes_total_bytes = self.get_bytes_total().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&bytes_total_bytes);
            offset += 4;
        }

        if bitmap.contains(FPVolumeBitmap::VOLUME_NAME) {
            // Offset is relative to the start of the params block (after the 2-byte bitmap).
            // The pascal string lands at offset+2 in the buffer; bitmap occupies [0..2],
            // so params-relative = (offset + 2) - 2 = offset.
            let params_relative_offset = offset as u16;
            output[offset..offset + 2].copy_from_slice(&params_relative_offset.to_be_bytes());
            offset += 2;

            output[offset] = self.name.len() as u8;
            offset += 1;

            output[offset..(offset + self.name.len())].copy_from_slice(self.name.as_bytes());
            offset += self.name.len();
        }

        Ok(offset)
    }

    /// Count the number of entries (files and folders) in a directory.
    /// This excludes "." and ".." entries automatically.
    /// Returns the total count as a u16 for the AFP OFFSPRING_COUNT parameter.
    pub async fn count_directory_entries(path: &PathBuf) -> std::io::Result<u16> {
        let mut entries = tokio::fs::read_dir(path).await?;
        let mut count: u16 = 0;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_hidden_entry(&name, entry.file_type().await?) {
                continue;
            }
            count = count.saturating_add(1);
        }
        Ok(count)
    }

    pub async fn get_directory_parms_resp(
        &self,
        bitmap: FPDirectoryBitmap,
        relative_path: &PathBuf,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let mut offset = 0;
        let mut variable_len_offset = 0;

        let id = *self
            .path_to_id
            .get(relative_path)
            .ok_or(AfpError::ObjectNotFound)?;
        let node = self.nodes.get(&id).ok_or(AfpError::ObjectNotFound)?;

        let full_path = self.path.join(relative_path);

        // As in `get_file_parms_resp`, ATTRIBUTES and FINDER_INFO share one read
        // of the Finder Info blob rather than fetching it twice.
        let finder_info =
            if bitmap.intersects(FPDirectoryBitmap::ATTRIBUTES | FPDirectoryBitmap::FINDER_INFO) {
                Some(node.get_finder_info(&self.path).await)
            } else {
                None
            };

        if bitmap.contains(FPDirectoryBitmap::ATTRIBUTES) {
            let invisible = finder_info
                .as_ref()
                .is_some_and(|fi| fi.flags.contains(FinderFlags::IS_INVISIBLE));
            let attributes: u16 = if invisible { 0x0001 } else { 0 };
            output[offset..offset + 2].copy_from_slice(&attributes.to_be_bytes());
            offset += 2;
        }

        if bitmap.contains(FPDirectoryBitmap::PARENT_DIR_ID) {
            output[offset..offset + 4].copy_from_slice(&node.parent_id.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::CREATE_DATE) {
            let created_at_bytes = self.get_created_at().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&created_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::MODIFICATION_DATE) {
            let modified_at_bytes = self.get_modified_at().await.to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&modified_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::BACKUP_DATE) {
            let backup_at_bytes = self.get_backup_at().to_be_bytes();
            output[offset..offset + 4].copy_from_slice(&backup_at_bytes);
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::FINDER_INFO) {
            let raw: [u8; 32] = finder_info.unwrap_or_default().into();
            output[offset..offset + 32].copy_from_slice(&raw);
            offset += 32;
        }

        if bitmap.contains(FPDirectoryBitmap::LONG_NAME) {
            let mut long_name_offset = bitmap.long_name_offset();
            output[offset..offset + 2].copy_from_slice(&(long_name_offset as u16).to_be_bytes());
            offset += 2;

            let encoded_name = mangle_name(&node.name);
            let name_len = encoded_name.len();
            output[long_name_offset] = name_len as u8;
            long_name_offset += 1;
            output[long_name_offset..long_name_offset + name_len]
                .copy_from_slice(&encoded_name);

            variable_len_offset += name_len + 1;
        }

        if bitmap.contains(FPDirectoryBitmap::SHORT_NAME) {
            // As in `Node::get_file_parms_resp`: offset 0 means "no short name".
            output[offset..offset + 2].fill(0);
            offset += 2;
        }

        if bitmap.contains(FPDirectoryBitmap::DIR_ID) {
            output[offset..offset + 4].copy_from_slice(&node.id.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::OFFSPRING_COUNT) {
            let count = Volume::count_directory_entries(&full_path)
                .await
                .map_err(|_| AfpError::ObjectNotFound)?;
            output[offset..offset + 2].copy_from_slice(&count.to_be_bytes());
            offset += 2;
        }

        if bitmap.contains(FPDirectoryBitmap::OWNER_ID) {
            output[offset..offset + 4].copy_from_slice(&0u32.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::GROUP_ID) {
            output[offset..offset + 4].copy_from_slice(&0u32.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::ACCESS_RIGHTS) {
            output[offset..offset + 4].copy_from_slice(&0x87070707u32.to_be_bytes());
            offset += 4;
        }

        if bitmap.contains(FPDirectoryBitmap::PRODOS_INFO) {
            // Directories are always file type $0F with aux type $0200.
            output[offset..offset + PRODOS_INFO_LEN]
                .copy_from_slice(&ProdosInfo::DIRECTORY.to_bytes());
            offset += PRODOS_INFO_LEN;
        }

        Ok(offset + variable_len_offset)
    }

    pub async fn get_file_parms_resp(
        &self,
        bitmap: FPFileBitmap,
        relative_path: &PathBuf,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let id = *self
            .path_to_id
            .get(relative_path)
            .ok_or(AfpError::ObjectNotFound)?;
        let node = self.nodes.get(&id).ok_or(AfpError::ObjectNotFound)?;

        node.get_file_parms_resp(&self.path, bitmap, output).await
    }

    pub async fn get_fork_parms(
        &self,
        bitmap: FPFileBitmap,
        fork_id: u16,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let (node_id, _fork_type) = self
            .fork_ref_to_node_id
            .get(&fork_id)
            .ok_or(AfpError::ObjectNotFound)?;
        let node = self.nodes.get(node_id).ok_or(AfpError::ObjectNotFound)?;

        node.get_file_parms_resp(&self.path, bitmap, output).await
    }

    pub async fn open_fork(
        &mut self,
        fork_type: ForkType,
        bitmap: FPFileBitmap,
        access_mode: u16,
        dir_id: u32,
        relative_path: &Path,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let mut offset = 0;

        // Resolve the node through resolve_node_lazy so that mangled names are
        // unmangled via the sled table and the parent directory is populated on
        // first access, without requiring a prior FPEnumerate call.
        let id = self.resolve_node_lazy(dir_id, relative_path).await?;
        let full_relative_path = self
            .nodes
            .get(&id)
            .ok_or(AfpError::ObjectNotFound)?
            .path
            .clone();

        match fork_type {
            ForkType::Data => {
                let node = self.nodes.get_mut(&id).ok_or(AfpError::ObjectNotFound)?;

                if node.data_fork.is_some() {
                    return Err(AfpError::FileBusy);
                }

                let absolute_path = self.path.join(&full_relative_path);
                node.open_data_fork(&absolute_path).await.map_err(|e| {
                    eprintln!("Error opening data fork: {:?}", e);
                    AfpError::AccessDenied
                })?;

                let fork_ref_num = self.next_fork_ref_num;
                self.next_fork_ref_num = self.next_fork_ref_num.wrapping_add(1);
                if self.next_fork_ref_num == 0 {
                    self.next_fork_ref_num = 1;
                }
                self.fork_ref_to_node_id.insert(fork_ref_num, (id, fork_type));
                self.fork_access.insert(fork_ref_num, access_mode);
                self.fork_pos.insert(fork_ref_num, 0);

                output[offset..offset + 2].copy_from_slice(&bitmap.bits().to_be_bytes());
                offset += 2;
                output[offset..offset + 2].copy_from_slice(&fork_ref_num.to_be_bytes());
                offset += 2;

                match self
                    .get_file_parms_resp(bitmap, &full_relative_path, &mut output[offset..])
                    .await
                {
                    Ok(len) => {
                        offset += len;
                        Ok(offset)
                    }
                    Err(e) => Err(e),
                }
            }
            ForkType::Resource => {
                let node = self.nodes.get_mut(&id).ok_or(AfpError::ObjectNotFound)?;

                if node.resource_fork.is_some() {
                    return Err(AfpError::FileBusy);
                }

                let (rsrc_target, _) =
                    resolve_resource_fork_path(&self.path, &node.path.clone()).await;
                node.open_resource_fork(&rsrc_target).await.map_err(|e| {
                    eprintln!("Error opening resource fork: {:?}", e);
                    AfpError::AccessDenied
                })?;

                let fork_ref_num = self.next_fork_ref_num;
                self.next_fork_ref_num = self.next_fork_ref_num.wrapping_add(1);
                if self.next_fork_ref_num == 0 {
                    self.next_fork_ref_num = 1;
                }
                self.fork_ref_to_node_id.insert(fork_ref_num, (id, fork_type));
                self.fork_access.insert(fork_ref_num, access_mode);
                self.fork_pos.insert(fork_ref_num, 0);

                output[offset..offset + 2].copy_from_slice(&bitmap.bits().to_be_bytes());
                offset += 2;
                output[offset..offset + 2].copy_from_slice(&fork_ref_num.to_be_bytes());
                offset += 2;

                match self
                    .get_file_parms_resp(bitmap, &full_relative_path, &mut output[offset..])
                    .await
                {
                    Ok(len) => {
                        offset += len;
                        Ok(offset)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    pub async fn open_dt(&mut self) -> Result<u16, AfpError> {
        // Create .AppleDesktop directory so offspring counts match ClassicStack behaviour.
        let apple_desktop = self.path.join(".AppleDesktop");
        if !apple_desktop.exists() {
            let _ = tokio::fs::create_dir(&apple_desktop).await;
        }
        Ok(self.desktop_database.dt_ref_num)
    }

    pub fn add_icon(
        &self,
        dt_ref_num: u16,
        req: &tailtalk_packets::afp::FPAddIcon,
        data: &[u8],
    ) -> Result<(), AfpError> {
        if self.desktop_database.dt_ref_num == dt_ref_num {
            return self.desktop_database.add_icon(req.file_creator, req.file_type, req.icon_type, data);
        }
        Err(AfpError::ItemNotFound)
    }

    pub fn get_icon(
        &self,
        dt_ref_num: u16,
        req: &tailtalk_packets::afp::FPGetIcon,
    ) -> Result<Vec<u8>, AfpError> {
        if self.desktop_database.dt_ref_num == dt_ref_num {
            return self.desktop_database.get_icon(req.file_creator, req.file_type, req.icon_type, req.size);
        }
        Err(AfpError::ItemNotFound)
    }

    pub fn get_icon_info(
        &self,
        dt_ref_num: u16,
        req: &tailtalk_packets::afp::FPGetIconInfo,
    ) -> Result<(u32, u32, u16), AfpError> {
        if self.desktop_database.dt_ref_num == dt_ref_num {
            return self.desktop_database.get_icon_info(req.file_creator, req.icon_type);
        }
        Err(AfpError::ItemNotFound)
    }

    /// Close an open fork.
    ///
    /// # Arguments
    /// * `fork_id` - The fork reference number to close
    ///
    /// # Returns
    /// Ok(()) if the fork was successfully closed, or an error if the fork_id is invalid
    pub async fn close_fork(&mut self, fork_id: u16) -> Result<(), AfpError> {
        let (node_id, fork_type) = *self
            .fork_ref_to_node_id
            .get(&fork_id)
            .ok_or(AfpError::ObjectNotFound)?;

        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(AfpError::ObjectNotFound)?;

        match fork_type {
            ForkType::Data => node.close_data_fork().await,
            ForkType::Resource => node.close_resource_fork().await,
        }

        self.fork_ref_to_node_id.remove(&fork_id);
        self.fork_access.remove(&fork_id);
        self.fork_pos.remove(&fork_id);
        // close_*_fork syncs on the way out, so this fork is clean (and its handle
        // is gone, making a later flush a no-op regardless).
        self.dirty_forks.remove(&(node_id, fork_type));
        self.fork_locks.remove(&fork_id);

        Ok(())
    }

    /// Read data from an open fork.
    ///
    /// # Arguments
    /// * `read_req` - The FPRead request containing fork_id, offset, req_count, and newline parameters
    /// * `output` - Buffer to write the read data into
    ///
    /// # Returns
    /// Ok(bytes_read) if successful, or an error if the fork_id is invalid or read fails
    pub async fn read(
        &mut self,
        read_req: &FPRead,
        output: &mut [u8],
    ) -> Result<(usize, bool), AfpError> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};

        let &(node_id, fork_type) = self
            .fork_ref_to_node_id
            .get(&read_req.fork_id)
            .ok_or(AfpError::ObjectNotFound)?;

        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(AfpError::ObjectNotFound)?;

        let file = match fork_type {
            ForkType::Data => node.data_fork.as_mut(),
            ForkType::Resource => node.resource_fork.as_mut(),
        }
        .ok_or(AfpError::ObjectNotFound)?;

        let start_offset = read_req.offset as u64;
        if self.fork_pos.get(&read_req.fork_id) != Some(&start_offset) {
            if let Err(e) = file.seek(std::io::SeekFrom::Start(start_offset)).await {
                error!("Failed to seek to offset {}: {:?}", read_req.offset, e);
                self.fork_pos.remove(&read_req.fork_id);
                return Err(AfpError::AccessDenied);
            }
            self.fork_pos.insert(read_req.fork_id, start_offset);
        }

        let max_bytes = std::cmp::min(read_req.req_count as usize, output.len());

        let (bytes_read, is_eof) = if read_req.newline_mask != 0 {
            // Read in bulk and scan for the newline in memory, rather than reading
            // a byte at a time to avoid overshooting it.
            let mut total_read = 0;
            let mut hit_eof = false;
            while total_read < max_bytes {
                match file.read(&mut output[total_read..max_bytes]).await {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(n) => {
                        let chunk_start = total_read;
                        total_read += n;
                        if let Some(i) = output[chunk_start..total_read]
                            .iter()
                            .position(|b| read_req.byte_matches_newline(*b))
                        {
                            // Keep everything through the newline and put the handle
                            // back where the client expects it for the next read.
                            total_read = chunk_start + i + 1;
                            break;
                        }
                    }
                    Err(e) => {
                        error!("Failed to read from fork: {:?}", e);
                        self.fork_pos.remove(&read_req.fork_id);
                        return Err(AfpError::AccessDenied);
                    }
                }
            }
            let end_offset = start_offset + total_read as u64;
            if let Err(e) = file.seek(std::io::SeekFrom::Start(end_offset)).await {
                error!("Failed to rewind after newline scan: {:?}", e);
                self.fork_pos.remove(&read_req.fork_id);
                return Err(AfpError::AccessDenied);
            }
            (total_read, hit_eof)
        } else {
            // tokio::fs::File::read() may return fewer bytes than requested even when
            // the file has more data (kernel buffer boundaries, page faults etc.).
            // We must loop until we fill max_bytes or hit a real EOF.
            let mut total_read = 0;
            let mut hit_eof = false;
            while total_read < max_bytes {
                match file.read(&mut output[total_read..max_bytes]).await {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(n) => {
                        total_read += n;
                    }
                    Err(e) => {
                        error!("Failed to read from fork: {:?}", e);
                        self.fork_pos.remove(&read_req.fork_id);
                        return Err(AfpError::AccessDenied);
                    }
                }
            }
            (total_read, hit_eof)
        };

        self.fork_pos
            .insert(read_req.fork_id, start_offset + bytes_read as u64);

        Ok((bytes_read, is_eof))
    }

    pub async fn set_fork_parms(&mut self, cmd: FPSetForkParms) -> Result<(), AfpError> {
        let (node_id, fork_type) = *self
            .fork_ref_to_node_id
            .get(&cmd.fork_ref_num)
            .ok_or(AfpError::ObjectNotFound)?;

        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(AfpError::ObjectNotFound)?;

        let mut resized = false;
        match fork_type {
            ForkType::Data => {
                if cmd.resource_fork_length.is_some() {
                    return Err(AfpError::BitmapErr);
                }
                if let Some(len) = cmd.data_fork_length {
                    let file = node.data_fork.as_mut().ok_or(AfpError::ObjectNotFound)?;
                    file.set_len(len as u64).await.map_err(|e| {
                        error!("Failed to set fork length: {:?}", e);
                        AfpError::AccessDenied
                    })?;
                    resized = true;
                }
            }
            ForkType::Resource => {
                if cmd.data_fork_length.is_some() {
                    return Err(AfpError::BitmapErr);
                }
                if let Some(len) = cmd.resource_fork_length {
                    let file = node
                        .resource_fork
                        .as_mut()
                        .ok_or(AfpError::ObjectNotFound)?;
                    file.set_len(len as u64).await.map_err(|e| {
                        error!("Failed to set resource fork length: {:?}", e);
                        AfpError::AccessDenied
                    })?;
                    resized = true;
                }
            }
        }

        // Only a request that actually resized the fork invalidates the cached
        // offset (truncation can leave the handle past the new end of file) and
        // leaves a new length to flush. A rejected or no-op request changes nothing.
        if resized {
            self.fork_pos.remove(&cmd.fork_ref_num);
            self.dirty_forks.insert((node_id, fork_type));
        }

        Ok(())
    }

    pub async fn enumerate(
        &mut self,
        enumerate_cmd: FPEnumerate,
        output: &mut [u8],
    ) -> Result<usize, AfpError> {
        let node_id = self.resolve_node(
            enumerate_cmd.directory_id,
            &afp_path_to_posix(enumerate_cmd.path.as_str()),
        )?;

        let (node_is_dir, node_path) = {
            let node = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?;
            (node.is_dir, node.path.clone())
        };

        if !node_is_dir {
            return Err(AfpError::ObjectTypeErr);
        }

        let start_index = enumerate_cmd.start_index as usize;
        if start_index == 0 {
            return Err(AfpError::ObjectNotFound);
        }

        // Build (or reuse) a sorted snapshot of this directory's entries. The first
        // page of a listing (start_index == 1) always rebuilds it from disk; later
        // pages reuse the snapshot, so paging is O(n) rather than O(n²) and stays
        // consistent even if the directory changes mid-enumeration.
        if start_index == 1 || !self.enum_cache.contains_key(&node_id) {
            let full_path = self.path.join(&node_path);
            let mut entries: Vec<(String, bool)> = Vec::new();
            let mut read_dir = tokio::fs::read_dir(&full_path)
                .await
                .map_err(|_| AfpError::ObjectNotFound)?;
            while let Some(entry) = read_dir
                .next_entry()
                .await
                .map_err(|_| AfpError::ObjectNotFound)?
            {
                let name = entry.file_name().to_string_lossy().to_string();
                let file_type = entry
                    .file_type()
                    .await
                    .map_err(|_| AfpError::ObjectNotFound)?;
                if is_hidden_entry(&name, file_type) {
                    continue;
                }
                entries.push((name, file_type.is_dir()));
            }
            entries.sort_by(|a, b| match (a.1, b.1) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.0.cmp(&b.0),
            });
            self.enum_cache.insert(node_id, entries);
        }

        let entries = self.enum_cache.get(&node_id).ok_or(AfpError::ObjectNotFound)?;

        if entries.is_empty() {
            self.enum_cache.remove(&node_id);
            return Err(AfpError::ObjectNotFound);
        }

        let start_idx = start_index - 1;
        let end_idx = std::cmp::min(start_idx + enumerate_cmd.req_count as usize, entries.len());

        // start_idx may be past the end of the directory; produce an empty page (count=0).
        // Clone the page so the immutable cache borrow ends before we mutate node maps below.
        let entries_to_return: Vec<(String, bool)> = if start_idx < entries.len() {
            entries[start_idx..end_idx].to_vec()
        } else {
            Vec::new()
        };

        let mut offset = 0;
        let count_offset = offset;
        offset += 2;
        let mut actual_count: u16 = 0;

        for (name, is_dir) in &entries_to_return {
            let entry_relative_path = node_path.join(name);

            if !self.path_to_id.contains_key(&entry_relative_path) {
                let new_id = self.next_id;
                self.next_id += 1;
                let afp_name_for_node = posix_name_to_afp(name);
                let new_node = Node {
                    id: new_id,
                    parent_id: node_id,
                    name: afp_name_for_node.clone(),
                    is_dir: *is_dir,
                    path: entry_relative_path.clone(),
                    data_fork: None,
                    resource_fork: None,
                };
                self.nodes.insert(new_id, new_node);
                self.path_to_id.insert(entry_relative_path.clone(), new_id);
                register_mangle_if_needed(&self.mangle_tree, &afp_name_for_node, name);
            }
            let mut entry_offset = offset;

            let afp_name = posix_name_to_afp(name);

            if *is_dir {
                let mut pad_byte = false;
                let mut directory_bitmap_len =
                    enumerate_cmd.directory_bitmap.response_len(&afp_name);
                if !directory_bitmap_len.is_multiple_of(2) {
                    directory_bitmap_len += 1;
                    pad_byte = true;
                }

                if offset + 2 + directory_bitmap_len > enumerate_cmd.max_reply_size as usize {
                    break;
                }

                output[entry_offset] = (directory_bitmap_len + 2) as u8;
                entry_offset += 1;

                output[entry_offset] = FileType::Directory.into();
                entry_offset += 1;

                match self
                    .get_directory_parms_resp(
                        enumerate_cmd.directory_bitmap,
                        &entry_relative_path,
                        &mut output[entry_offset..],
                    )
                    .await
                {
                    Ok(len) => {
                        entry_offset += len;
                        if pad_byte {
                            output[entry_offset] = 0;
                            entry_offset += 1;
                        }
                        offset = entry_offset;
                        actual_count += 1;
                    }
                    Err(e) => {
                        tracing::error!(
                            "BUG: failed to get parms for {:?}: {:?}",
                            entry_relative_path,
                            e
                        );
                        continue;
                    }
                }
            } else {
                let mut pad_byte = false;
                let mut file_bitmap_len = enumerate_cmd.file_bitmap.response_len(&afp_name);
                if !file_bitmap_len.is_multiple_of(2) {
                    file_bitmap_len += 1;
                    pad_byte = true;
                }

                if offset + 2 + file_bitmap_len > enumerate_cmd.max_reply_size as usize {
                    break;
                }

                output[entry_offset] = (file_bitmap_len + 2) as u8;
                entry_offset += 1;

                output[entry_offset] = FileType::File.into();
                entry_offset += 1;

                match self
                    .get_file_parms_resp(
                        enumerate_cmd.file_bitmap,
                        &entry_relative_path,
                        &mut output[entry_offset..],
                    )
                    .await
                {
                    Ok(len) => {
                        entry_offset += len;
                        if pad_byte {
                            output[entry_offset] = 0;
                            entry_offset += 1;
                        }
                        offset = entry_offset;
                        actual_count += 1;
                    }
                    Err(e) => {
                        tracing::error!(
                            "BUG: failed to get parms for {:?}: {:?}",
                            entry_relative_path,
                            e
                        );
                        continue;
                    }
                }
            }

        }

        output[count_offset..count_offset + 2].copy_from_slice(&actual_count.to_be_bytes());

        Ok(offset)
    }

    /// Lock or unlock a byte range in an open fork.
    ///
    /// # Arguments
    /// * `lock_req` - The FPByteRangeLock request containing fork_id, offset, length, and flags
    ///
    /// # Returns
    /// On success, returns the first byte of the locked range (for lock operations) or 0 (for unlock operations).
    /// Returns an error if:
    /// - The fork_id is invalid
    /// - A conflicting lock exists (when locking)
    /// - The lock doesn't exist (when unlocking)
    pub async fn byte_range_lock(
        &mut self,
        lock_req: &tailtalk_packets::afp::FPByteRangeLock,
    ) -> Result<u32, AfpError> {
        // Verify the fork exists
        let (node_id, _fork_type) = self
            .fork_ref_to_node_id
            .get(&lock_req.fork_id)
            .ok_or(AfpError::ObjectNotFound)?;

        // Get the fork size to calculate absolute offset if needed
        let node = self.nodes.get(node_id).ok_or(AfpError::ObjectNotFound)?;
        let absolute_path = self.path.join(&node.path);
        let metadata = tokio::fs::metadata(&absolute_path)
            .await
            .map_err(|_| AfpError::ObjectNotFound)?;
        let fork_size = metadata.len();

        // Calculate the absolute offset based on start_end_flag
        let absolute_offset: u64 = match lock_req.flags.contains(FPByteRangeLockFlags::END) {
            false => {
                // Offset from start - treat as unsigned
                if lock_req.offset < 0 {
                    // Negative offset from start doesn't make sense, treat as 0
                    0
                } else {
                    lock_req.offset as u64
                }
            }
            true => {
                // Offset from end - can be negative
                if lock_req.offset < 0 {
                    // Negative offset from end (e.g., -10 means 10 bytes before EOF)
                    fork_size.saturating_sub((-lock_req.offset) as u64)
                } else {
                    // Positive offset from end (beyond EOF)
                    fork_size.saturating_add(lock_req.offset as u64)
                }
            }
        };

        let lock_end = absolute_offset.saturating_add(lock_req.length as u64);

        // Get or create the lock list for this fork
        let locks = self.fork_locks.entry(lock_req.fork_id).or_default();

        match lock_req.flags.contains(FPByteRangeLockFlags::UNLOCK) {
            false => {
                // Check for conflicting locks
                for (existing_offset, existing_length) in locks.iter() {
                    let existing_end = existing_offset.saturating_add(*existing_length);

                    // Check if ranges overlap
                    if absolute_offset < existing_end && lock_end > *existing_offset {
                        return Err(AfpError::RangeOverlap);
                    }
                }

                // Add the new lock
                locks.push((absolute_offset, lock_req.length as u64));
                // Return the first byte of the locked range
                Ok(absolute_offset as u32)
            }
            true => {
                // Find and remove the matching lock
                if let Some(pos) = locks.iter().position(|(off, len)| {
                    *off == absolute_offset && *len == lock_req.length as u64
                }) {
                    locks.remove(pos);
                    // Return 0 for unlock operations
                    Ok(0)
                } else {
                    // Lock not found - return RangeNotLocked error
                    Err(AfpError::RangeNotLocked)
                }
            }
        }
    }

    /// Moves and/or renames a file or directory.
    ///
    /// `src_dir_id + src_path` identifies the object to move.
    /// `dst_dir_id + dst_path` identifies the destination directory.
    /// `new_name` is the new name; pass an empty string to keep the original name.
    pub async fn move_and_rename(
        &mut self,
        src_dir_id: u32,
        dst_dir_id: u32,
        src_path: &std::path::Path,
        dst_path: &std::path::Path,
        new_name: &str,
    ) -> Result<(), AfpError> {
        let src_node_id = self.resolve_node_lazy(src_dir_id, src_path).await?;

        if src_node_id <= 2 {
            return Err(AfpError::AccessDenied);
        }

        let dst_node_id = self.resolve_node_lazy(dst_dir_id, dst_path).await?;

        // Snapshot what we need from both nodes before taking mut references.
        let (src_old_name, src_old_relative, src_is_dir) = {
            let n = self
                .nodes
                .get(&src_node_id)
                .ok_or(AfpError::ObjectNotFound)?;
            (n.name.clone(), n.path.clone(), n.is_dir)
        };
        let dst_relative = {
            let n = self
                .nodes
                .get(&dst_node_id)
                .ok_or(AfpError::ObjectNotFound)?;
            if !n.is_dir {
                return Err(AfpError::ObjectTypeErr);
            }
            n.path.clone()
        };

        // src_old_name is the AFP name (node.name invariant); new_name is AFP from the client.
        let effective_afp_name = if new_name.is_empty() {
            src_old_name.clone()
        } else {
            new_name.to_string()
        };
        let effective_posix_name = afp_name_to_posix_component(&effective_afp_name);

        let new_relative = dst_relative.join(&effective_posix_name);

        // Conflict check — allow same-path (pure rename or no-op move).
        if new_relative != src_old_relative && self.path_to_id.contains_key(&new_relative) {
            return Err(AfpError::ObjectExists);
        }

        let old_absolute = self.path.join(&src_old_relative);
        let new_absolute = self.path.join(&new_relative);

        tokio::fs::rename(&old_absolute, &new_absolute)
            .await
            .map_err(|e| {
                error!("move {:?} → {:?}: {:?}", old_absolute, new_absolute, e);
                AfpError::AccessDenied
            })?;

        // Move resource fork sidecar for files.
        if !src_is_dir {
            let old_sidecar = rsrc_path(&self.path, &src_old_relative);
            if old_sidecar.exists() {
                let new_sidecar = rsrc_path(&self.path, &new_relative);
                let _ = tokio::fs::rename(&old_sidecar, &new_sidecar).await;
            }
        }

        // Update path_to_id and node entries.
        // For directories we must also rebase every child path stored in the map.
        self.path_to_id.remove(&src_old_relative);
        self.path_to_id.insert(new_relative.clone(), src_node_id);

        {
            let node = self.nodes.get_mut(&src_node_id).unwrap();
            node.parent_id = dst_node_id;
            node.name = effective_afp_name.clone();
            node.path = new_relative.clone();
        }

        if src_is_dir {
            let child_updates: Vec<(u32, PathBuf, PathBuf)> = self
                .nodes
                .iter()
                .filter(|(id, node)| {
                    **id != src_node_id && node.path.starts_with(&src_old_relative)
                })
                .map(|(id, node)| {
                    let suffix = node.path.strip_prefix(&src_old_relative).unwrap();
                    let new_child_path = new_relative.join(suffix);
                    (*id, node.path.clone(), new_child_path)
                })
                .collect();

            for (id, old_path, new_child_path) in child_updates {
                self.path_to_id.remove(&old_path);
                self.path_to_id.insert(new_child_path.clone(), id);
                let _ = self.desktop_database.move_comment(&old_path, &new_child_path);
                self.nodes.get_mut(&id).unwrap().path = new_child_path;
            }
        }

        // Migrate comment and APPL registration to the new path.
        let _ = self.desktop_database.move_comment(&src_old_relative, &new_relative);
        if !src_is_dir {
            let old_path_str = src_old_relative.to_string_lossy();
            let new_path_str = new_relative.to_string_lossy();
            let _ = self.desktop_database.move_appl_path(&old_path_str, &new_path_str, src_dir_id, dst_node_id);
        }

        // A rename to a long name must be reversible immediately.
        register_mangle_if_needed(&self.mangle_tree, &effective_afp_name, &effective_posix_name);
        self.enum_cache.clear();

        Ok(())
    }

    /// Renames a file or directory within its current parent directory.
    pub async fn rename(
        &mut self,
        dir_id: u32,
        src_path: &std::path::Path,
        new_name: &str,
    ) -> Result<(), AfpError> {
        self.move_and_rename(dir_id, dir_id, src_path, std::path::Path::new(""), new_name)
            .await
    }

    pub async fn delete(&mut self, delete_req: &FPDelete) -> Result<(), AfpError> {
        let node_id = self
            .resolve_node_lazy(
                delete_req.directory_id,
                &afp_path_to_posix(delete_req.path.as_str()),
            )
            .await?;

        // Cannot delete root
        if node_id == 2 {
            return Err(AfpError::AccessDenied);
        }

        let (is_dir, full_path, relative_path, is_open) = {
            let node = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?;
            (
                node.is_dir,
                self.path.join(&node.path),
                node.path.clone(),
                node.data_fork.is_some(),
            )
        };

        if !is_dir {
            // Check if file is open
            if is_open {
                return Err(AfpError::FileBusy);
            }

            tokio::fs::remove_file(&full_path).await.map_err(|e| {
                error!("Failed to remove file {:?}: {:?}", full_path, e);
                AfpError::AccessDenied
            })?;
        } else {
            // Check if directory is empty
            let mut read_dir = tokio::fs::read_dir(&full_path).await.map_err(|e| {
                error!("Failed to read directory {:?}: {:?}", full_path, e);
                AfpError::ObjectNotFound
            })?;

            if let Ok(Some(_)) = read_dir.next_entry().await {
                return Err(AfpError::DirNotEmpty);
            }

            tokio::fs::remove_dir(&full_path).await.map_err(|e| {
                error!("Failed to remove directory {:?}: {:?}", full_path, e);
                AfpError::AccessDenied
            })?;
        }

        // Remove resource fork sidecar if present, ignoring errors (may not exist)
        if !is_dir {
            let sidecar = rsrc_path(&self.path, &relative_path);
            let _ = tokio::fs::remove_file(&sidecar).await;
        }

        // Clean up desktop DB entries for this path.
        // Icons are keyed by type/creator and are intentionally shared, so they are not removed.
        let _ = self.desktop_database.remove_comment(&relative_path);
        if !is_dir {
            let path_str = relative_path.to_string_lossy();
            let parent_id = self.nodes.get(&node_id).map(|n| n.parent_id).unwrap_or(0);
            let _ = self.desktop_database.delete_appls_for_path(parent_id, &path_str);
        }

        self.nodes.remove(&node_id);
        self.path_to_id.remove(&relative_path);
        self.enum_cache.clear();

        Ok(())
    }

    /// Server-side copy of a file's data fork (and resource fork sidecar if present)
    /// into a destination directory.
    ///
    /// Returns the new node's ID on success.
    pub async fn copy_file(
        &mut self,
        src_dir_id: u32,
        src_path: &Path,
        dst_dir_id: u32,
        dst_path: &Path,
        new_name: &str,
    ) -> Result<u32, AfpError> {
        let src_node_id = self.resolve_node_lazy(src_dir_id, src_path).await?;

        let (src_is_dir, src_relative, src_name) = {
            let n = self.nodes.get(&src_node_id).ok_or(AfpError::ObjectNotFound)?;
            if n.is_dir {
                return Err(AfpError::ObjectTypeErr);
            }
            (n.is_dir, n.path.clone(), n.name.clone())
        };
        let _ = src_is_dir;

        let dst_node_id = self.resolve_node_lazy(dst_dir_id, dst_path).await?;
        let dst_relative = {
            let n = self.nodes.get(&dst_node_id).ok_or(AfpError::ObjectNotFound)?;
            if !n.is_dir {
                return Err(AfpError::ObjectTypeErr);
            }
            n.path.clone()
        };

        // src_name is the AFP name (node.name invariant); new_name is AFP from the client.
        let effective_afp_name = if new_name.is_empty() { src_name.as_str() } else { new_name };
        let effective_posix_name = afp_name_to_posix_component(effective_afp_name);

        let new_relative = dst_relative.join(&effective_posix_name);
        if self.path_to_id.contains_key(&new_relative) {
            return Err(AfpError::ObjectExists);
        }

        let src_absolute = self.path.join(&src_relative);
        let dst_absolute = self.path.join(&new_relative);

        tokio::fs::copy(&src_absolute, &dst_absolute).await.map_err(|e| {
            error!("copy_file {:?} → {:?}: {:?}", src_absolute, dst_absolute, e);
            AfpError::AccessDenied
        })?;

        // tokio::fs::copy doesn't carry metadata — copy it explicitly per platform.
        #[cfg(all(unix, not(target_os = "macos")))]
        for attr in xattr::list(&src_absolute).into_iter().flatten() {
            if let Ok(Some(val)) = xattr::get(&src_absolute, &attr) {
                let _ = xattr::set(&dst_absolute, &attr, &val);
            }
        }
        #[cfg(windows)]
        {
            let src_stream = format!("{}:{}", src_absolute.display(), FINDER_INFO_STREAM);
            let dst_stream = format!("{}:{}", dst_absolute.display(), FINDER_INFO_STREAM);
            if let Ok(data) = std::fs::read(&src_stream) {
                let _ = std::fs::write(&dst_stream, &data);
            }
        }

        // Copy resource fork sidecar if it exists.
        let src_sidecar = rsrc_path(&self.path, &src_relative);
        if src_sidecar.exists() {
            let dst_sidecar = rsrc_path(&self.path, &new_relative);
            if let Some(parent) = dst_sidecar.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            let _ = tokio::fs::copy(&src_sidecar, &dst_sidecar).await;
        }

        // Copy comment and APPL registration to the new path.
        let _ = self.desktop_database.copy_comment(&src_relative, &new_relative);
        let src_path_str = src_relative.to_string_lossy();
        let new_path_str = new_relative.to_string_lossy();
        let _ = self.desktop_database.copy_appl(&src_path_str, &new_path_str, src_dir_id, dst_node_id);

        let new_id = self.next_id;
        self.next_id += 1;

        let node = Node {
            id: new_id,
            parent_id: dst_node_id,
            name: effective_afp_name.to_string(),
            is_dir: false,
            path: new_relative.clone(),
            data_fork: None,
            resource_fork: None,
        };

        self.nodes.insert(new_id, node);
        self.path_to_id.insert(new_relative, new_id);
        register_mangle_if_needed(&self.mangle_tree, effective_afp_name, &effective_posix_name);
        self.enum_cache.clear();

        Ok(new_id)
    }

    /// Flush written file contents to persistent storage, for FPFlush.
    ///
    /// Only forks written since their last sync are touched. `sync_data` is
    /// sufficient here: it persists the contents and the file size needed to read
    /// them back, without `sync_all`'s extra metadata journal write.
    ///
    /// # Returns
    /// Ok(()) if all syncs succeeded, or an error if any sync operation failed
    pub async fn sync(&mut self) -> Result<(), AfpError> {
        if self.dirty_forks.is_empty() {
            return Ok(());
        }

        let mut result = Ok(());
        for (node_id, fork_type) in std::mem::take(&mut self.dirty_forks) {
            let Some(node) = self.nodes.get_mut(&node_id) else {
                continue;
            };
            let file = match fork_type {
                ForkType::Data => node.data_fork.as_mut(),
                ForkType::Resource => node.resource_fork.as_mut(),
            };
            if let Some(file) = file
                && let Err(e) = file.sync_data().await
            {
                error!("Failed to sync {:?} fork {:?}: {:?}", fork_type, node.path, e);
                // Still dirty, so put it back for a later flush to retry.
                self.dirty_forks.insert((node_id, fork_type));
                result = Err(AfpError::AccessDenied);
            }
        }
        result
    }

    /// Sync only the single fork named by `fork_id` to disk, for FPFlushFork.
    /// Unknown fork IDs are treated as a no-op success.
    pub async fn sync_fork(&mut self, fork_id: u16) -> Result<(), AfpError> {
        let Some(&(node_id, fork_type)) = self.fork_ref_to_node_id.get(&fork_id) else {
            return Ok(());
        };
        let node = self.nodes.get_mut(&node_id).ok_or(AfpError::ObjectNotFound)?;
        let file = match fork_type {
            ForkType::Data => node.data_fork.as_mut(),
            ForkType::Resource => node.resource_fork.as_mut(),
        };
        if let Some(file) = file {
            file.sync_data().await.map_err(|e| {
                error!("Failed to sync fork {fork_id}: {:?}", e);
                AfpError::AccessDenied
            })?;
        }
        self.dirty_forks.remove(&(node_id, fork_type));
        Ok(())
    }

    pub async fn write_fork(
        &mut self,
        fork_id: u16,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, AfpError> {
        // Reject writes to a fork the client opened without write access. A mode of
        // 0 means the client left access unspecified, which we allow (matching prior
        // behaviour); only an explicit read-only open is enforced.
        if let Some(&mode) = self.fork_access.get(&fork_id)
            && mode != 0
            && mode & AFP_ACCESS_WRITE == 0
        {
            return Err(AfpError::AccessDenied);
        }

        let &(node_id, fork_type) = self
            .fork_ref_to_node_id
            .get(&fork_id)
            .ok_or(AfpError::AccessDenied)?;

        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(AfpError::ObjectNotFound)?;

        tracing::info!(
            "Writing {} bytes to fork {} at offset {}",
            data.len(),
            fork_id,
            offset
        );

        use tokio::io::{AsyncSeekExt, AsyncWriteExt};

        let file = match fork_type {
            ForkType::Data => node.data_fork.as_mut(),
            ForkType::Resource => node.resource_fork.as_mut(),
        }
        .ok_or(AfpError::AccessDenied)?;

        // Same conditional seek as `read`: sequential writes are already in position.
        if self.fork_pos.get(&fork_id) != Some(&offset) {
            if let Err(e) = file.seek(tokio::io::SeekFrom::Start(offset)).await {
                error!("Failed to seek to offset {offset}: {:?}", e);
                self.fork_pos.remove(&fork_id);
                return Err(AfpError::MiscErr);
            }
            self.fork_pos.insert(fork_id, offset);
        }

        let write_result = file.write_all(data).await;

        // Mark dirty even on a partial/failed write: bytes may already have reached
        // the page cache, and FPFlush must not skip them.
        self.dirty_forks.insert((node_id, fork_type));

        if let Err(e) = write_result {
            error!("Failed to write to fork {fork_id}: {:?}", e);
            self.fork_pos.remove(&fork_id);
            return Err(AfpError::MiscErr);
        }

        self.fork_pos.insert(fork_id, offset + data.len() as u64);

        Ok(data.len())
    }

    pub fn add_appl(
        &self,
        req: &tailtalk_packets::afp::FPAddAPPL,
    ) -> Result<(), AfpError> {
        if self.desktop_database.dt_ref_num == req.dt_ref_num {
            return self.desktop_database.add_appl(req.file_creator, req.tag, req.directory_id, req.path.as_str());
        }
        Err(AfpError::ItemNotFound)
    }

    pub fn remove_appl(
        &self,
        req: &tailtalk_packets::afp::FPRemoveAPPL,
    ) -> Result<(), AfpError> {
        if self.desktop_database.dt_ref_num == req.dt_ref_num {
            return self.desktop_database.remove_appl(req.file_creator, req.directory_id, req.path.as_str());
        }
        Err(AfpError::ItemNotFound)
    }

    pub fn get_appl(
        &self,
        req: &tailtalk_packets::afp::FPGetAPPL,
    ) -> Result<(u32, u32, String), AfpError> {
        if self.desktop_database.dt_ref_num == req.dt_ref_num {
            return self.desktop_database.get_appl(req.file_creator, req.appl_index);
        }
        Err(AfpError::ItemNotFound)
    }

    pub fn set_comment(
        &self,
        directory_id: u32,
        path: &Path,
        comment: &[u8],
    ) -> Result<(), AfpError> {
        let node_id = self.resolve_node(directory_id, path)?;
        let rel_path = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?.path.clone();
        self.desktop_database.set_comment(&rel_path, comment)
    }

    pub fn get_comment(&self, directory_id: u32, path: &Path) -> Result<Vec<u8>, AfpError> {
        let node_id = self.resolve_node(directory_id, path)?;
        let rel_path = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?.path.clone();
        self.desktop_database.get_comment(&rel_path)
    }

    pub fn remove_comment(&self, directory_id: u32, path: &Path) -> Result<(), AfpError> {
        let node_id = self.resolve_node(directory_id, path)?;
        let rel_path = self.nodes.get(&node_id).ok_or(AfpError::ObjectNotFound)?.path.clone();
        self.desktop_database.remove_comment(&rel_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tailtalk_packets::afp::{FPDelete, FPDirectoryBitmap, FPEnumerate, FPFileBitmap};
    use tempfile::tempdir;
    use tokio::fs::File;

    /// Create a Volume backed by a temporary sled DB rooted at `path`.
    /// All tests should use this instead of calling `Volume::new` directly.
    async fn make_test_volume(name: String, path: PathBuf) -> Volume {
        let db = crate::afp::DesktopDatabase::open_or_create(&path).unwrap();
        Volume::new(name, path, 1, db).await
    }

    /// Close a `Volume` and wait for its sled file lock to be released.
    ///
    /// `Volume` holds `sled::Tree` handles rather than the `Db`, and a live `Tree`
    /// keeps the lock held. Dropping the `Volume` releases them, but the drop can
    /// land on another tokio worker, so a restart-style test that reopens the same
    /// path immediately can still hit `EWOULDBLOCK`. Block until the lock is
    /// actually free so the reopen is deterministic.
    async fn close_test_volume(volume: Volume) {
        let path = volume.path.clone();
        drop(volume);
        for _ in 0..500 {
            if crate::afp::DesktopDatabase::open_or_create(&path).is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("sled lock at {path:?} still held 500ms after dropping the Volume");
    }

    /// The name is the one variable-length parameter, reached through an offset,
    /// so it is where a length mismatch turns into lost bytes.
    fn assert_name_fits(output: &[u8], name_offset: usize, written: usize, expected: &[u8]) {
        let len = output[name_offset] as usize;
        assert!(
            name_offset + 1 + len <= written,
            "name runs past the reported length"
        );
        assert_eq!(&output[name_offset + 1..name_offset + 1 + len], expected);
    }


    #[test]
    fn afp_path_to_posix_strips_traversal() {
        // "." and ".." components are dropped so a join can't escape the volume root.
        assert_eq!(afp_path_to_posix("..:..:etc:passwd"), PathBuf::from("etc/passwd"));
        assert_eq!(afp_path_to_posix(".:foo"), PathBuf::from("foo"));
        assert_eq!(afp_path_to_posix("a:..:b"), PathBuf::from("a/b"));
        // A normal path is unaffected; ':' is the AFP separator, '/' maps to ':'.
        assert_eq!(afp_path_to_posix("dir:file.txt"), PathBuf::from("dir/file.txt"));
    }

    #[test]
    fn icon_cr_round_trips_through_posix_conversion() {
        // On Windows the magic name is aliased on disk; elsewhere it passes through
        // unchanged (the raw carriage return round-trips fine on macOS/Linux today).
        let on_disk = afp_path_to_posix(ICON_CR_NAME);
        assert_eq!(on_disk, PathBuf::from(icon_cr_on_disk_name()));
        assert_eq!(posix_name_to_afp(icon_cr_on_disk_name()), ICON_CR_NAME);
        #[cfg(not(windows))]
        assert_eq!(icon_cr_on_disk_name(), ICON_CR_NAME, "non-Windows must not alias Icon\\r");
        #[cfg(windows)]
        assert_ne!(icon_cr_on_disk_name(), ICON_CR_NAME, "Windows must alias Icon\\r");
    }

    #[tokio::test]
    async fn create_file_cannot_escape_volume_root() {
        let outer = tempdir().unwrap();
        let root_path = outer.path().join("share");
        tokio::fs::create_dir(&root_path).await.unwrap();
        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        // A client path of "..:escaped.txt" must not create a file in the parent
        // of the volume root; the ".." is stripped so it lands inside the volume.
        volume
            .create_file(CreateFlag::Soft, 2, afp_path_to_posix("..:escaped.txt"))
            .await
            .unwrap();

        assert!(!outer.path().join("escaped.txt").exists(), "file escaped the volume root");
        assert!(root_path.join("escaped.txt").exists(), "file should stay inside the volume");
    }

    #[tokio::test]
    async fn write_to_read_only_fork_is_denied() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("ro.txt")).await.unwrap();
        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        let mut output = [0u8; 256];
        // Open with the Read bit only (0x01), no Write bit.
        volume
            .open_fork(ForkType::Data, FPFileBitmap::FILE_NUMBER, 0x0001, 2,
                       &PathBuf::from("ro.txt"), &mut output)
            .await
            .unwrap();
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());

        assert_eq!(
            volume.write_fork(fork_ref, 0, b"nope").await,
            Err(AfpError::AccessDenied),
            "writing a read-only fork must be denied"
        );
    }

    #[tokio::test]
    async fn test_enumerate_volume_root() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        let volume_name = "TestVol".to_string();

        let file1_path = root_path.join("file1.txt");
        let file2_path = root_path.join("file2.txt");

        File::create(&file1_path).await.unwrap();
        File::create(&file2_path).await.unwrap();

        let mut volume = make_test_volume(volume_name, root_path.clone()).await;

        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: 2,
            file_bitmap: FPFileBitmap::LONG_NAME | FPFileBitmap::FILE_NUMBER, // Request simple info
            directory_bitmap: FPDirectoryBitmap::LONG_NAME | FPDirectoryBitmap::DIR_ID,
            req_count: 69,
            start_index: 1,
            max_reply_size: 1024,
            path: "".into(), // Empty path
        };

        let mut output = [0u8; 1024];

        let result = volume.enumerate(enumerate_cmd, &mut output).await;

        assert!(result.is_ok(), "Enumerate failed: {:?}", result.err());

        let count = u16::from_be_bytes(output[0..2].try_into().unwrap());
        println!("Enumerated {} items", count);

        assert_eq!(count, 2, "Should have found 2 files");
    }

    // Regression test for the ATP bitmap truncation bug:
    // enumerate() must never write more bytes than max_reply_size, even when
    // the last entry that fits would push the offset exactly over the limit.
    //
    // Entry size arithmetic for LONG_NAME | FILE_NUMBER with a 10-char name:
    //   response_len(10) = long_name_offset(6) + 10 + 1 = 17  (odd → padded to 18)
    //   bytes per entry  = 1 (length field) + 1 (type field) + 18 = 20
    //
    // With max_reply_size=55 and a 2-byte count prefix at offset 0:
    //   Entry 1 starts at offset  2; would end at 22 — fits (22 ≤ 55)  → include
    //   Entry 2 starts at offset 22; would end at 42 — fits (42 ≤ 55)  → include
    //   Entry 3 starts at offset 42; would end at 62 — does NOT fit    → stop
    //
    // Before the fix the check fired AFTER writing, so all 3 entries were
    // included and offset=62 was returned, overflowing max_reply_size by 7 bytes.
    #[tokio::test]
    async fn test_enumerate_respects_max_reply_size() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        // 10-char names, all files
        for i in 0..10u32 {
            File::create(root_path.join(format!("file_{}.txt", i)))
                .await
                .unwrap();
        }

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        let bitmap = FPFileBitmap::LONG_NAME | FPFileBitmap::FILE_NUMBER;
        let max_reply_size: u16 = 55;

        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: 2,
            file_bitmap: bitmap,
            directory_bitmap: FPDirectoryBitmap::empty(),
            req_count: 100,
            start_index: 1,
            max_reply_size,
            path: "".into(),
        };

        let mut output = [0u8; 512];
        let offset = volume
            .enumerate(enumerate_cmd, &mut output)
            .await
            .unwrap();

        assert!(
            offset <= max_reply_size as usize,
            "enumerate wrote {} bytes but max_reply_size is {}",
            offset,
            max_reply_size
        );

        let count = u16::from_be_bytes(output[0..2].try_into().unwrap());
        assert_eq!(count, 2, "expected exactly 2 entries to fit in {} bytes", max_reply_size);
    }

    #[tokio::test]
    async fn test_open_fork_and_write() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        // File at root
        File::create(root_path.join("root_file.txt")).await.unwrap();

        // File in subdirectory
        tokio::fs::create_dir(root_path.join("subdir"))
            .await
            .unwrap();
        File::create(root_path.join("subdir").join("sub_file.txt"))
            .await
            .unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        let mut output = [0u8; 256];

        // Open fork for root-level file (dir_id = 2)
        let result = volume
            .open_fork(
                ForkType::Data,
                FPFileBitmap::FILE_NUMBER,
                0,
                2,
                &PathBuf::from("root_file.txt"),
                &mut output,
            )
            .await;
        assert!(
            result.is_ok(),
            "open_fork at root failed: {:?}",
            result.err()
        );
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());
        assert!(fork_ref > 0);

        volume.write_fork(fork_ref, 0, b"hello root").await.unwrap();

        // Opening the same file a second time while already open should fail
        let double_open = volume
            .open_fork(
                ForkType::Data,
                FPFileBitmap::FILE_NUMBER,
                0,
                2,
                &PathBuf::from("root_file.txt"),
                &mut output,
            )
            .await;
        assert_eq!(
            double_open,
            Err(AfpError::FileBusy),
            "double open should return FileBusy"
        );

        volume.close_fork(fork_ref).await.unwrap();

        // Open fork for file in subdirectory (dir_id = subdir node)
        let subdir_id = volume.resolve_node_lazy(2, Path::new("subdir")).await.unwrap();
        let result = volume
            .open_fork(
                ForkType::Data,
                FPFileBitmap::FILE_NUMBER,
                0,
                subdir_id,
                &PathBuf::from("sub_file.txt"),
                &mut output,
            )
            .await;
        assert!(
            result.is_ok(),
            "open_fork in subdir failed: {:?}",
            result.err()
        );
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());
        assert!(fork_ref > 0);

        volume
            .write_fork(fork_ref, 0, b"hello subdir")
            .await
            .unwrap();
        volume.close_fork(fork_ref).await.unwrap();
    }

    #[tokio::test]
    async fn test_resource_fork_roundtrip() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("rsrc_test.txt")).await.unwrap();

        // File in a subdirectory too
        tokio::fs::create_dir(root_path.join("subdir"))
            .await
            .unwrap();
        File::create(root_path.join("subdir").join("rsrc_sub.txt"))
            .await
            .unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        let mut output = [0u8; 256];

        // --- Root-level file ---
        let result = volume
            .open_fork(
                ForkType::Resource,
                FPFileBitmap::RESOURCE_FORK_LENGTH,
                0,
                2,
                &PathBuf::from("rsrc_test.txt"),
                &mut output,
            )
            .await;
        assert!(
            result.is_ok(),
            "open resource fork failed: {:?}",
            result.err()
        );
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());

        let payload = b"resource fork data";
        volume.write_fork(fork_ref, 0, payload).await.unwrap();
        volume.close_fork(fork_ref).await.unwrap();

        // On macOS writes land in the native resource fork; elsewhere in the sidecar.
        #[cfg(target_os = "macos")]
        {
            let native = root_path.join("rsrc_test.txt").join("..namedfork").join("rsrc");
            let contents = tokio::fs::read(&native).await.unwrap();
            assert_eq!(contents, payload);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let sidecar = rsrc_path(&root_path, Path::new("rsrc_test.txt"));
            assert!(sidecar.exists(), "sidecar file should exist at {:?}", sidecar);
            let contents = tokio::fs::read(&sidecar).await.unwrap();
            assert_eq!(contents, payload);
        }

        // RESOURCE_FORK_LENGTH should now reflect the written size
        let node_id = volume.resolve_node_lazy(2, Path::new("rsrc_test.txt")).await.unwrap();
        let mut parms_output = [0u8; 64];
        let (_, bytes_written) = volume
            .get_node_parms(
                node_id,
                FPFileBitmap::RESOURCE_FORK_LENGTH,
                FPDirectoryBitmap::empty(),
                &mut parms_output,
            )
            .await
            .unwrap();
        assert_eq!(bytes_written, 4);
        let reported_len = u32::from_be_bytes(parms_output[0..4].try_into().unwrap());
        assert_eq!(reported_len as usize, payload.len());

        // --- File in subdirectory ---
        let subdir_id = volume.resolve_node_lazy(2, Path::new("subdir")).await.unwrap();
        let result = volume
            .open_fork(
                ForkType::Resource,
                FPFileBitmap::RESOURCE_FORK_LENGTH,
                0,
                subdir_id,
                &PathBuf::from("rsrc_sub.txt"),
                &mut output,
            )
            .await;
        assert!(
            result.is_ok(),
            "open resource fork in subdir failed: {:?}",
            result.err()
        );
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());

        volume
            .write_fork(fork_ref, 0, b"sub resource")
            .await
            .unwrap();
        volume.close_fork(fork_ref).await.unwrap();

        #[cfg(target_os = "macos")]
        {
            let native = root_path.join("subdir").join("rsrc_sub.txt").join("..namedfork").join("rsrc");
            let contents = tokio::fs::read(&native).await.unwrap();
            assert_eq!(contents, b"sub resource");
        }
        #[cfg(not(target_os = "macos"))]
        {
            let sub_sidecar = rsrc_path(&root_path, Path::new("subdir/rsrc_sub.txt"));
            assert!(sub_sidecar.exists(), "subdir sidecar should exist at {:?}", sub_sidecar);
        }

        // Deleting the file should remove it (and its sidecar on non-macOS)
        let delete_req = FPDelete {
            volume_id: 1,
            directory_id: 2,
            path: "rsrc_test.txt".into(),
        };
        volume.delete(&delete_req).await.unwrap();
        assert!(
            !root_path.join("rsrc_test.txt").exists(),
            "file should be removed after delete"
        );
    }

    /// Reproduces the bug where copying an APPL from modern macOS Finder
    /// into the volume directory caused 0 KB transfers to classic Mac.
    /// Modern Finder stores the resource fork as `com.apple.ResourceFork`
    /// (i.e. the named fork at `<file>/..namedfork/rsrc`) rather than in
    /// TailTalk's sidecar. A pre-existing empty sidecar — which `open_fork`
    /// previously left behind on every open — must not shadow it.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn test_resource_fork_falls_back_to_macos_named_fork() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        let file_path = root_path.join("MacApp");
        File::create(&file_path).await.unwrap();

        let rsrc_payload = b"native resource fork bytes from xattr";
        xattr::set(&file_path, "com.apple.ResourceFork", rsrc_payload).unwrap();

        // Simulate a stale, zero-byte sidecar left by a previous open_fork
        // (the real cause of the original bug).
        let sidecar = rsrc_path(&root_path, Path::new("MacApp"));
        tokio::fs::create_dir_all(sidecar.parent().unwrap()).await.unwrap();
        tokio::fs::File::create(&sidecar).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        // Length reported via enumerate / get_file_parms must come from the
        // native fork, not the empty sidecar.
        let node_id = volume.resolve_node_lazy(2, Path::new("MacApp")).await.unwrap();
        let mut parms_output = [0u8; 64];
        let (_, bytes_written) = volume
            .get_node_parms(
                node_id,
                FPFileBitmap::RESOURCE_FORK_LENGTH,
                FPDirectoryBitmap::empty(),
                &mut parms_output,
            )
            .await
            .unwrap();
        assert_eq!(bytes_written, 4);
        let reported_len = u32::from_be_bytes(parms_output[0..4].try_into().unwrap());
        assert_eq!(
            reported_len as usize,
            rsrc_payload.len(),
            "RESOURCE_FORK_LENGTH must reflect the native named fork"
        );

        // Opening and reading must return the native fork's bytes.
        let mut output = [0u8; 256];
        volume
            .open_fork(
                ForkType::Resource,
                FPFileBitmap::RESOURCE_FORK_LENGTH,
                0,
                2,
                &PathBuf::from("MacApp"),
                &mut output,
            )
            .await
            .unwrap();
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());

        let mut buf = vec![0u8; 256];
        let (n, _eof) = volume
            .read(
                &FPRead {
                    fork_id: fork_ref,
                    offset: 0,
                    req_count: 256,
                    newline_mask: 0,
                    newline_char: 0,
                },
                &mut buf,
            )
            .await
            .unwrap();
        assert_eq!(&buf[..n], rsrc_payload);
    }

    /// Open a data fork on a file containing `contents` and return the volume and fork ref.
    async fn volume_with_open_data_fork(
        dir: &Path,
        name: &str,
        contents: &[u8],
    ) -> (Volume, u16) {
        tokio::fs::write(dir.join(name), contents).await.unwrap();
        let mut volume = make_test_volume("TestVol".to_string(), dir.to_path_buf()).await;
        volume.walk_dir(PathBuf::new()).await.unwrap();

        let mut output = [0u8; 256];
        volume
            .open_fork(
                ForkType::Data,
                FPFileBitmap::DATA_FORK_LENGTH,
                0,
                2,
                &PathBuf::from(name),
                &mut output,
            )
            .await
            .unwrap();
        let fork_ref = u16::from_be_bytes(output[2..4].try_into().unwrap());
        (volume, fork_ref)
    }

    /// Reading with a newline mask stops just past the first matching byte, and
    /// leaves the fork positioned there so the next sequential read continues
    /// from the following line rather than skipping the buffered remainder.
    #[tokio::test]
    async fn test_read_newline_stops_and_leaves_offset_after_delimiter() {
        let dir = tempdir().unwrap();
        let (mut volume, fork_ref) =
            volume_with_open_data_fork(dir.path(), "lines.txt", b"one\ntwo\nthree").await;

        let read_line = |offset: u32| FPRead {
            fork_id: fork_ref,
            offset,
            req_count: 256,
            newline_mask: 0xFF,
            newline_char: b'\n',
        };

        let mut buf = vec![0u8; 256];
        let (n, _) = volume.read(&read_line(0), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"one\n", "read should stop just past the newline");

        // The fork must now sit at offset 4, so the follow-up read picks up "two\n"
        // instead of resuming past the bytes the bulk read pulled into memory.
        let (n, _) = volume.read(&read_line(n as u32), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"two\n");

        let (n, eof) = volume.read(&read_line(8), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"three");
        assert!(eof, "final read with no trailing newline should report EOF");
    }

    /// Sequential reads reuse the cached fork position (skipping the seek), while a
    /// random-access read still lands on the right bytes.
    #[tokio::test]
    async fn test_read_sequential_and_random_access_offsets() {
        let dir = tempdir().unwrap();
        let (mut volume, fork_ref) =
            volume_with_open_data_fork(dir.path(), "abc.bin", b"ABCDEFGHIJ").await;

        let read_at = |offset: u32, req_count: u32| FPRead {
            fork_id: fork_ref,
            offset,
            req_count,
            newline_mask: 0,
            newline_char: 0,
        };

        let mut buf = vec![0u8; 4];
        let (n, _) = volume.read(&read_at(0, 4), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ABCD");
        assert_eq!(volume.fork_pos.get(&fork_ref), Some(&4));

        // Sequential: hits the no-seek path.
        let (n, _) = volume.read(&read_at(4, 4), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"EFGH");

        // Backwards seek must still be honoured.
        let (n, _) = volume.read(&read_at(1, 3), &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"BCD");
        assert_eq!(volume.fork_pos.get(&fork_ref), Some(&4));
    }

    /// FPFlush only syncs forks that were actually written, and writing marks the
    /// fork dirty so the flush is not skipped.
    #[tokio::test]
    async fn test_flush_tracks_dirty_forks() {
        let dir = tempdir().unwrap();
        let (mut volume, fork_ref) =
            volume_with_open_data_fork(dir.path(), "data.bin", b"initial").await;

        // Opening and reading alone leaves nothing to flush.
        let mut buf = vec![0u8; 8];
        volume
            .read(
                &FPRead { fork_id: fork_ref, offset: 0, req_count: 7, newline_mask: 0, newline_char: 0 },
                &mut buf,
            )
            .await
            .unwrap();
        assert!(volume.dirty_forks.is_empty(), "a read must not dirty the fork");

        volume.write_fork(fork_ref, 0, b"changed").await.unwrap();
        assert!(!volume.dirty_forks.is_empty(), "a write must dirty the fork");

        volume.sync().await.unwrap();
        assert!(volume.dirty_forks.is_empty(), "flush must clear the dirty set");
        assert_eq!(
            tokio::fs::read(dir.path().join("data.bin")).await.unwrap(),
            b"changed"
        );
    }

    /// Newline reads must report EOF exactly as a byte-at-a-time scan would:
    /// true when the file runs out before a delimiter, false when one is found.
    #[tokio::test]
    async fn test_read_newline_eof_semantics() {
        let dir = tempdir().unwrap();

        // No newline anywhere, file shorter than req_count -> EOF reported.
        let (mut v, f) = volume_with_open_data_fork(dir.path(), "noeol.txt", b"abc").await;
        let mut buf = vec![0u8; 64];
        let (n, eof) = v.read(&FPRead { fork_id: f, offset: 0, req_count: 10,
            newline_mask: 0xFF, newline_char: b'\n' }, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc");
        assert!(eof, "running out of data before a delimiter must report EOF");

        // Newline present -> not EOF, even though more data follows.
        let dir2 = tempdir().unwrap();
        let (mut v2, f2) = volume_with_open_data_fork(dir2.path(), "eol.txt", b"abc\ndef").await;
        let (n, eof) = v2.read(&FPRead { fork_id: f2, offset: 0, req_count: 10,
            newline_mask: 0xFF, newline_char: b'\n' }, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc\n");
        assert!(!eof, "finding a delimiter is not EOF");

        // Delimiter beyond req_count -> fills exactly req_count, not EOF.
        let dir3 = tempdir().unwrap();
        let (mut v3, f3) = volume_with_open_data_fork(dir3.path(), "far.txt", b"abcdefghij\nrest").await;
        let (n, eof) = v3.read(&FPRead { fork_id: f3, offset: 0, req_count: 4,
            newline_mask: 0xFF, newline_char: b'\n' }, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abcd");
        assert!(!eof, "hitting req_count before the delimiter is not EOF");
    }

    /// A rejected FPSetForkParms must not dirty the fork or drop its cached
    /// offset: nothing on disk changed, so a later flush has nothing to do.
    #[tokio::test]
    async fn test_set_fork_parms_rejected_request_is_not_dirtying() {
        let dir = tempdir().unwrap();
        let (mut v, f) = volume_with_open_data_fork(dir.path(), "sz.bin", b"0123456789").await;

        // Establish a cached position via a read.
        let mut buf = vec![0u8; 4];
        v.read(&FPRead { fork_id: f, offset: 0, req_count: 4, newline_mask: 0, newline_char: 0 },
            &mut buf).await.unwrap();
        assert_eq!(v.fork_pos.get(&f), Some(&4));

        // Setting a resource-fork length on a data fork is a BitmapErr, and must
        // leave both the dirty set and the cached offset untouched.
        let err = v.set_fork_parms(FPSetForkParms {
            fork_ref_num: f, file_bitmap: FPFileBitmap::RESOURCE_FORK_LENGTH,
            data_fork_length: None, resource_fork_length: Some(1),
        }).await.unwrap_err();
        assert_eq!(err, AfpError::BitmapErr);
        assert!(v.dirty_forks.is_empty(), "a rejected resize must not dirty the fork");
        assert_eq!(v.fork_pos.get(&f), Some(&4), "a rejected resize must not drop the offset");

        // A real resize does dirty it and does invalidate the offset.
        v.set_fork_parms(FPSetForkParms {
            fork_ref_num: f, file_bitmap: FPFileBitmap::DATA_FORK_LENGTH,
            data_fork_length: Some(2), resource_fork_length: None,
        }).await.unwrap();
        assert!(!v.dirty_forks.is_empty(), "a real resize must dirty the fork");
        assert_eq!(v.fork_pos.get(&f), None, "a real resize must drop the cached offset");
    }

    #[tokio::test]
    async fn test_resolve_node_identity() {
        let dir = tempdir().unwrap();
        let volume = make_test_volume("TestVol".to_string(), dir.path().to_path_buf()).await;

        // ID 1 + empty path = ID 1 (virtual parent-of-root)
        assert_eq!(volume.resolve_node(1, Path::new("")).unwrap(), 1);

        // ID 1 + null byte path = ID 1 (AFP null-terminated empty)
        assert_eq!(volume.resolve_node(1, Path::new("\0")).unwrap(), 1);

        // ID 1 + volume name = root (ID 2)
        assert_eq!(volume.resolve_node(1, Path::new("TestVol")).unwrap(), 2);

        // ID 2 + empty path = ID 2 (root identity)
        assert_eq!(volume.resolve_node(2, Path::new("")).unwrap(), 2);
    }

    #[tokio::test]
    async fn test_resolve_subdir() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("subdir"))
            .await
            .unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        // Resolve subdir from root
        let subdir_id = volume.resolve_node_lazy(2, Path::new("subdir")).await.unwrap();
        assert!(subdir_id >= 3, "subdir should have a real node ID");

        // Identity lookup on the subdir itself
        assert_eq!(
            volume.resolve_node(subdir_id, Path::new("")).unwrap(),
            subdir_id
        );

        // Null-byte path also resolves as identity
        assert_eq!(
            volume.resolve_node(subdir_id, Path::new("\0")).unwrap(),
            subdir_id
        );
    }

    #[tokio::test]
    async fn test_enumerate_subdirectory() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        let subdir = root_path.join("subdir");
        tokio::fs::create_dir(&subdir).await.unwrap();
        File::create(subdir.join("a.txt")).await.unwrap();
        File::create(subdir.join("b.txt")).await.unwrap();
        File::create(subdir.join("c.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let subdir_id = volume.resolve_node_lazy(2, Path::new("subdir")).await.unwrap();

        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: subdir_id,
            file_bitmap: FPFileBitmap::LONG_NAME | FPFileBitmap::FILE_NUMBER,
            directory_bitmap: FPDirectoryBitmap::LONG_NAME | FPDirectoryBitmap::DIR_ID,
            req_count: 100,
            start_index: 1,
            max_reply_size: 2048,
            path: "".into(),
        };

        let mut output = [0u8; 2048];
        let result = volume.enumerate(enumerate_cmd, &mut output).await;
        assert!(result.is_ok(), "enumerate failed: {:?}", result.err());

        let count = u16::from_be_bytes(output[0..2].try_into().unwrap());
        assert_eq!(count, 3, "should enumerate 3 files inside subdir");

        // start_index = 0 is invalid (AFP uses 1-based indexing) and must not panic
        let zero_index_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: subdir_id,
            file_bitmap: FPFileBitmap::LONG_NAME,
            directory_bitmap: FPDirectoryBitmap::empty(),
            req_count: 10,
            start_index: 0,
            max_reply_size: 2048,
            path: "".into(),
        };
        let result = volume.enumerate(zero_index_cmd, &mut output).await;
        assert_eq!(
            result,
            Err(AfpError::ObjectNotFound),
            "start_index=0 should return ObjectNotFound"
        );
    }

    #[tokio::test]
    async fn test_finder_info_roundtrip() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("mydir"))
            .await
            .unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("mydir")).await.unwrap();

        // Build a recognisable 32-byte Finder Info payload
        let mut finder_info = [0u8; 32];
        finder_info[0..4].copy_from_slice(b"TEST");
        finder_info[28..32].copy_from_slice(b"TAIL");

        volume
            .set_node_parms(
                node_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::FINDER_INFO,
                &finder_info,
            )
            .await
            .unwrap();

        let mut output = [0u8; 256];
        let (is_dir, bytes_written) = volume
            .get_node_parms(
                node_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::FINDER_INFO,
                &mut output,
            )
            .await
            .unwrap();

        assert!(is_dir);
        assert_eq!(bytes_written, 32);
        assert_eq!(
            &output[0..32],
            &finder_info,
            "finder info roundtrip mismatch"
        );
    }

    #[tokio::test]
    async fn test_delete_file() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("todelete.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        let delete_req = FPDelete {
            volume_id: 1,
            directory_id: 2,
            path: "todelete.txt".into(),
        };

        volume.delete(&delete_req).await.unwrap();

        assert!(
            !root_path.join("todelete.txt").exists(),
            "file should be gone from disk"
        );

        let result = volume.resolve_node(2, Path::new("todelete.txt"));
        assert!(result.is_err(), "node should be removed from volume index");
    }

    #[tokio::test]
    async fn test_delete_nonempty_dir_fails() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        let subdir = root_path.join("notempty");
        tokio::fs::create_dir(&subdir).await.unwrap();
        File::create(subdir.join("occupant.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        let delete_req = FPDelete {
            volume_id: 1,
            directory_id: 2,
            path: "notempty".into(),
        };

        let result = volume.delete(&delete_req).await;
        assert_eq!(result, Err(AfpError::DirNotEmpty));
    }

    #[tokio::test]
    async fn test_file_backup_date_is_sentinel() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("test.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("test.txt")).await.unwrap();

        let mut output = [0u8; 64];
        let (is_dir, bytes_written) = volume
            .get_node_parms(
                node_id,
                FPFileBitmap::BACKUP_DATE,
                FPDirectoryBitmap::empty(),
                &mut output,
            )
            .await
            .unwrap();

        assert!(!is_dir);
        assert_eq!(bytes_written, 4);
        let backup_date = u32::from_be_bytes(output[0..4].try_into().unwrap());
        assert_eq!(
            backup_date,
            crate::AFP_DATE_NEVER,
            "backup date should be the earliest representable time (never backed up)"
        );
    }

    #[tokio::test]
    async fn test_finder_info_roundtrip_file() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("test.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("test.txt")).await.unwrap();

        let mut finder_info = [0u8; 32];
        finder_info[0..4].copy_from_slice(b"TEXT");
        finder_info[4..8].copy_from_slice(b"ttxt");

        // FPDirectoryBitmap::FINDER_INFO is reused here — files use the same bit position
        volume
            .set_node_parms(
                node_id,
                FPFileBitmap::FINDER_INFO,
                FPDirectoryBitmap::empty(),
                &finder_info,
            )
            .await
            .unwrap();

        let mut output = [0u8; 256];
        let (is_dir, bytes_written) = volume
            .get_node_parms(
                node_id,
                FPFileBitmap::FINDER_INFO,
                FPDirectoryBitmap::empty(),
                &mut output,
            )
            .await
            .unwrap();

        assert!(!is_dir);
        assert_eq!(bytes_written, 32);
        assert_eq!(
            &output[0..32],
            &finder_info,
            "finder info roundtrip failed for file"
        );
    }

    #[tokio::test]
    async fn test_delete_empty_dir() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("emptydir"))
            .await
            .unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        let delete_req = FPDelete {
            volume_id: 1,
            directory_id: 2,
            path: "emptydir".into(),
        };

        volume.delete(&delete_req).await.unwrap();

        assert!(
            !root_path.join("emptydir").exists(),
            "dir should be gone from disk"
        );

        let result = volume.resolve_node(2, Path::new("emptydir"));
        assert!(result.is_err(), "node should be removed from volume index");
    }

    // Recreates the sequence a Mac Finder performs when disconnecting from a volume:
    // create "Network Trash Folder" at root, create a per-client "Trash Can #N" inside it,
    // verify the DIDs returned are sane, enumerate the container, delete the trash can,
    // then verify that both an enumerate on the now-empty container and a direct DID lookup
    // on the deleted node return ObjectNotFound.
    #[tokio::test]
    async fn test_trash_folder_lifecycle() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        // Step 1: Finder creates "Network Trash Folder" at volume root (DID=2).
        let network_trash_id = volume
            .create_dir(2, PathBuf::from("Network Trash Folder"))
            .await
            .unwrap();
        assert!(network_trash_id >= 3, "should receive a real DID");

        // Step 2: Finder creates "Trash Can #2" inside "Network Trash Folder".
        let trash_can_id = volume
            .create_dir(network_trash_id, PathBuf::from("Trash Can #2"))
            .await
            .unwrap();
        assert!(
            trash_can_id > network_trash_id,
            "child DID must be greater than parent DID"
        );

        // Step 3: FPGetFileDirParms on "Network Trash Folder" — verify PARENT_DIR_ID and DIR_ID.
        let mut output = [0u8; 256];
        let (is_dir, bytes_written) = volume
            .get_node_parms(
                network_trash_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::PARENT_DIR_ID | FPDirectoryBitmap::DIR_ID,
                &mut output,
            )
            .await
            .unwrap();
        assert!(
            is_dir,
            "Network Trash Folder must be reported as a directory"
        );
        assert_eq!(bytes_written, 8);
        let parent_dir_id = u32::from_be_bytes(output[0..4].try_into().unwrap());
        let dir_id = u32::from_be_bytes(output[4..8].try_into().unwrap());
        assert_eq!(
            parent_dir_id, 2,
            "Network Trash Folder's parent should be volume root (DID=2)"
        );
        assert_eq!(
            dir_id, network_trash_id,
            "DIR_ID must match the ID returned by create_dir"
        );

        // Step 4: FPGetFileDirParms on "Trash Can #2" — verify PARENT_DIR_ID and DIR_ID.
        output.fill(0);
        let (is_dir, bytes_written) = volume
            .get_node_parms(
                trash_can_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::PARENT_DIR_ID | FPDirectoryBitmap::DIR_ID,
                &mut output,
            )
            .await
            .unwrap();
        assert!(is_dir, "Trash Can must be reported as a directory");
        assert_eq!(bytes_written, 8);
        let parent_dir_id = u32::from_be_bytes(output[0..4].try_into().unwrap());
        let dir_id = u32::from_be_bytes(output[4..8].try_into().unwrap());
        assert_eq!(
            parent_dir_id, network_trash_id,
            "Trash Can's parent should be Network Trash Folder"
        );
        assert_eq!(
            dir_id, trash_can_id,
            "DIR_ID must match the ID returned by create_dir"
        );

        // Step 5: FPEnumerate "Network Trash Folder" — should yield exactly "Trash Can #2".
        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: network_trash_id,
            file_bitmap: FPFileBitmap::LONG_NAME,
            directory_bitmap: FPDirectoryBitmap::LONG_NAME
                | FPDirectoryBitmap::DIR_ID
                | FPDirectoryBitmap::PARENT_DIR_ID,
            req_count: 100,
            start_index: 1,
            max_reply_size: 2048,
            path: "".into(),
        };
        let mut enum_buf = [0u8; 2048];
        let result = volume.enumerate(enumerate_cmd, &mut enum_buf).await;
        assert!(
            result.is_ok(),
            "enumerate should succeed: {:?}",
            result.err()
        );
        let count = u16::from_be_bytes(enum_buf[0..2].try_into().unwrap());
        assert_eq!(
            count, 1,
            "Network Trash Folder should contain exactly Trash Can #2"
        );

        // Step 6: FPDelete "Trash Can #2" by parent DID + name (how the Finder issues it).
        let delete_req = FPDelete {
            volume_id: 1,
            directory_id: network_trash_id,
            path: "Trash Can #2".into(),
        };
        volume.delete(&delete_req).await.unwrap();
        assert!(
            !root_path
                .join("Network Trash Folder")
                .join("Trash Can #2")
                .exists(),
            "Trash Can #2 must be gone from disk"
        );

        // Step 7: FPEnumerate "Network Trash Folder" after deletion — must return ObjectNotFound
        // because the directory is now empty (AFP 2.x convention).
        let enumerate_empty = FPEnumerate {
            volume_id: 1,
            directory_id: network_trash_id,
            file_bitmap: FPFileBitmap::LONG_NAME,
            directory_bitmap: FPDirectoryBitmap::LONG_NAME,
            req_count: 100,
            start_index: 1,
            max_reply_size: 2048,
            path: "".into(),
        };
        let result = volume.enumerate(enumerate_empty, &mut enum_buf).await;
        assert_eq!(
            result,
            Err(AfpError::ObjectNotFound),
            "empty directory enumeration should return ObjectNotFound"
        );

        // Step 8: FPGetFileDirParms by old DID — must return ObjectNotFound.
        output.fill(0);
        let result = volume
            .get_node_parms(
                trash_can_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::DIR_ID,
                &mut output,
            )
            .await;
        assert_eq!(
            result,
            Err(AfpError::ObjectNotFound),
            "deleted node must not be found by its old DID"
        );

        // Step 9: resolve by name in parent must also fail.
        let result = volume.resolve_node(network_trash_id, Path::new("Trash Can #2"));
        assert!(result.is_err(), "deleted dir must not resolve by name");
    }

    #[tokio::test]
    async fn test_comment_set_get_remove() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("readme.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.walk_dir(PathBuf::new()).await.unwrap();

        // Set
        volume
            .set_comment(2, Path::new("readme.txt"), b"hello comment")
            .unwrap();

        // Get returns what was set
        let got = volume.get_comment(2, Path::new("readme.txt")).unwrap();
        assert_eq!(got, b"hello comment");

        // Remove
        volume
            .remove_comment(2, Path::new("readme.txt"))
            .unwrap();

        // Get after remove returns ItemNotFound
        assert_eq!(
            volume.get_comment(2, Path::new("readme.txt")),
            Err(AfpError::ItemNotFound)
        );
    }

    #[tokio::test]
    async fn test_comment_survives_volume_restart() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("persist.txt")).await.unwrap();

        // First volume instance: set a comment
        {
            let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
            volume.open_dt().await.unwrap();
            volume.walk_dir(PathBuf::new()).await.unwrap();
            volume
                .set_comment(2, Path::new("persist.txt"), b"survives restart")
                .unwrap();
            close_test_volume(volume).await;
        }

        // Second volume instance (simulates server restart): comment must still be there
        {
            let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
            volume.open_dt().await.unwrap();
            volume.walk_dir(PathBuf::new()).await.unwrap();
            let got = volume
                .get_comment(2, Path::new("persist.txt"))
                .unwrap();
            assert_eq!(got, b"survives restart");
        }
    }

    #[tokio::test]
    async fn test_comment_follows_rename() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("before.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.walk_dir(PathBuf::new()).await.unwrap();

        volume.set_comment(2, Path::new("before.txt"), b"my comment").unwrap();
        volume.rename(2, Path::new("before.txt"), "after.txt").await.unwrap();

        // Comment must be accessible under the new name.
        let got = volume.get_comment(2, Path::new("after.txt")).unwrap();
        assert_eq!(got, b"my comment");

        // Old path no longer resolves — node itself is gone.
        assert_eq!(
            volume.get_comment(2, Path::new("before.txt")),
            Err(AfpError::ObjectNotFound)
        );
    }

    #[tokio::test]
    async fn test_comment_follows_move() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("src_dir")).await.unwrap();
        tokio::fs::create_dir(root_path.join("dst_dir")).await.unwrap();
        File::create(root_path.join("src_dir").join("file.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.walk_dir(PathBuf::new()).await.unwrap();

        let src_dir_id = volume.resolve_node(2, Path::new("src_dir")).unwrap();
        let dst_dir_id = volume.resolve_node(2, Path::new("dst_dir")).unwrap();

        volume.set_comment(src_dir_id, Path::new("file.txt"), b"moved comment").unwrap();
        volume
            .move_and_rename(src_dir_id, dst_dir_id, Path::new("file.txt"), Path::new(""), "")
            .await
            .unwrap();

        let got = volume.get_comment(dst_dir_id, Path::new("file.txt")).unwrap();
        assert_eq!(got, b"moved comment");

        // Old path no longer resolves — node itself is gone from src_dir.
        assert_eq!(
            volume.get_comment(src_dir_id, Path::new("file.txt")),
            Err(AfpError::ObjectNotFound)
        );
    }

    #[tokio::test]
    async fn test_comment_copied_with_file() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("dst_dir")).await.unwrap();
        File::create(root_path.join("original.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.walk_dir(PathBuf::new()).await.unwrap();

        let dst_dir_id = volume.resolve_node(2, Path::new("dst_dir")).unwrap();

        volume.set_comment(2, Path::new("original.txt"), b"copied comment").unwrap();
        volume
            .copy_file(2, Path::new("original.txt"), dst_dir_id, Path::new(""), "copy.txt")
            .await
            .unwrap();

        // Both source and destination should have the comment.
        let src_got = volume.get_comment(2, Path::new("original.txt")).unwrap();
        assert_eq!(src_got, b"copied comment");

        let dst_got = volume.get_comment(dst_dir_id, Path::new("copy.txt")).unwrap();
        assert_eq!(dst_got, b"copied comment");
    }

    #[tokio::test]
    async fn test_comment_removed_on_delete() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("doomed.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.walk_dir(PathBuf::new()).await.unwrap();

        volume.set_comment(2, Path::new("doomed.txt"), b"goodbye").unwrap();

        let delete_req = tailtalk_packets::afp::FPDelete {
            volume_id: 1,
            directory_id: 2,
            path: "doomed.txt".into(),
        };
        volume.delete(&delete_req).await.unwrap();

        // Close the volume to release the sled handle, then reopen to verify the comment is gone.
        close_test_volume(volume).await;
        let verify_db = crate::afp::DesktopDatabase::open_or_create(&root_path).unwrap();
        assert_eq!(
            crate::afp::DesktopDatabase::from_db(verify_db, 1).unwrap()
                .get_comment(std::path::Path::new("doomed.txt")),
            Err(AfpError::ItemNotFound),
            "comment should have been deleted with the file"
        );
    }

    // Volume::new now initialises DesktopDatabase eagerly, so comment operations
    // work without a preceding FPOpenDT call. This test pins that behaviour.
    #[tokio::test]
    async fn test_set_comment_works_without_open_dt() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("note.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        // Deliberately skipping open_dt().
        volume.ensure_dir_populated(2).await.unwrap();

        assert!(
            volume.set_comment(2, Path::new("note.txt"), b"hello").is_ok(),
            "set_comment should succeed without a prior FPOpenDT"
        );
        assert_eq!(
            volume.get_comment(2, Path::new("note.txt")).unwrap(),
            b"hello"
        );
    }

    // ── open_fork with mangled name ─────────────────────────────────────────

    #[tokio::test]
    async fn test_open_fork_succeeds_with_mangled_name() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        let long_name = "This file has a very long name that exceeds the 31 byte AFP limit.txt";
        File::create(root_path.join(long_name)).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        // Enumerate so the Mac client would have the mangled name.
        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: 2,
            file_bitmap: FPFileBitmap::LONG_NAME | FPFileBitmap::FILE_NUMBER,
            directory_bitmap: FPDirectoryBitmap::LONG_NAME | FPDirectoryBitmap::DIR_ID,
            req_count: 100,
            start_index: 1,
            max_reply_size: 1024,
            path: "".into(),
        };
        let mut output = [0u8; 1024];
        volume.enumerate(enumerate_cmd, &mut output).await.unwrap();

        // The client now sends FPOpenFork with the mangled name.
        let mangled_str = client_visible_name(long_name);
        let result = volume
            .open_fork(
                ForkType::Data,
                FPFileBitmap::FILE_NUMBER,
                0,
                2,
                &PathBuf::from(&mangled_str),
                &mut output,
            )
            .await;

        assert!(
            result.is_ok(),
            "open_fork must succeed when given a mangled name: {:?}",
            result.err()
        );
    }

    // ── Mangle registration via enumerate ───────────────────────────────────
    //
    // The enumerate() code path has its own node-creation loop. This test
    // ensures that mangle entries are registered there too, which is the path
    // the Mac client exercises when it lists a directory.

    #[tokio::test]
    async fn test_mangle_registered_via_enumerate_path() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        let long_name = "This file has a very long name that exceeds the 31 byte AFP limit.txt";
        File::create(root_path.join(long_name)).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;

        // Enumerate the root directory — this is the code path a Mac client takes.
        // Deliberately NOT calling ensure_dir_populated or walk_volume first.
        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: 2,
            file_bitmap: FPFileBitmap::LONG_NAME | FPFileBitmap::FILE_NUMBER,
            directory_bitmap: FPDirectoryBitmap::LONG_NAME | FPDirectoryBitmap::DIR_ID,
            req_count: 100,
            start_index: 1,
            max_reply_size: 1024,
            path: "".into(),
        };
        let mut output = [0u8; 1024];
        volume.enumerate(enumerate_cmd, &mut output).await.unwrap();

        // The Mac now tries to open the file by its mangled name.
        // This must succeed — the mangle entry must have been registered during enumerate.
        let mangled_str = client_visible_name(long_name);
        let result = volume.resolve_node(2, Path::new(&mangled_str));
        assert!(
            result.is_ok(),
            "mangle entry must be registered during enumerate so subsequent \
             file operations by mangled name succeed: {:?}",
            result.err()
        );
    }

    // ── Mangle / unmangle integration tests ─────────────────────────────────

    /// Helper: compute the UTF-8 string a Mac client would receive for a name
    /// after it passes through mangle_name → wire → MacRoman decode.
    fn client_visible_name(posix_name: &str) -> String {
        let mangled = mangle_name(posix_name);
        let (s, _, _) = MACINTOSH.decode(&mangled);
        s.into_owned()
    }

    #[tokio::test]
    async fn test_short_name_resolves_directly_without_mangling() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("short.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();

        let id = volume.resolve_node_lazy(2, Path::new("short.txt")).await;
        assert!(id.is_ok(), "short name should resolve without mangling");
    }

    #[tokio::test]
    async fn test_resolve_node_by_mangled_long_name() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        let long_name = "This file has a very long name that exceeds the 31 byte AFP limit.txt";
        File::create(root_path.join(long_name)).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        volume.open_dt().await.unwrap();
        volume.ensure_dir_populated(2).await.unwrap();

        let mangled_str = client_visible_name(long_name);
        assert_ne!(mangled_str, long_name, "sanity: name should have been mangled");

        let result = volume.resolve_node(2, Path::new(&mangled_str));
        assert!(result.is_ok(), "resolve_node should find the file by its mangled name: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_resolve_mangled_name_after_simulated_restart() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();

        let long_name = "This file has a very long name that exceeds the 31 byte AFP limit.txt";
        File::create(root_path.join(long_name)).await.unwrap();

        // Session 1: make_test_volume opens (or creates) the sled DB at root_path/.tailtalk/desktop.db
        // and registers the mangle entry.
        {
            let mut vol = make_test_volume("TestVol".to_string(), root_path.clone()).await;
            vol.open_dt().await.unwrap();
            vol.ensure_dir_populated(2).await.unwrap();
            close_test_volume(vol).await;
        } // vol is dropped — in-memory path_to_id is gone, sled entry persists on disk.

        // Session 2: new Volume backed by the same on-disk DB; mangle entry survives.
        let mut vol2 = make_test_volume("TestVol".to_string(), root_path.clone()).await;
        vol2.open_dt().await.unwrap();
        vol2.ensure_dir_populated(2).await.unwrap();

        let mangled_str = client_visible_name(long_name);
        let result = vol2.resolve_node(2, Path::new(&mangled_str));
        assert!(
            result.is_ok(),
            "resolve_node should find the file by mangled name after a simulated server restart: {:?}",
            result.err()
        );
    }

    /// A parameter block is framed by the length its bitmap implies, so
    /// `response_len()` and the writers have to agree bit for bit. A field the
    /// writer forgets, or one it writes that the helper doesn't count, shifts
    /// everything after it and the client sees a truncated name rather than an
    /// error. Checking each bit on its own and then all of them together holds
    /// that for every parameter, not just whichever one last went wrong.
    #[tokio::test]
    async fn parms_response_length_matches_the_bitmap() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("mydir")).await.unwrap();
        File::create(root_path.join("myfile.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let dir_id = volume.resolve_node_lazy(2, Path::new("mydir")).await.unwrap();
        let file_id = volume.resolve_node_lazy(2, Path::new("myfile.txt")).await.unwrap();

        for bitmap in FPDirectoryBitmap::all().iter().chain([FPDirectoryBitmap::all()]) {
            let mut output = [0u8; 512];
            let (is_dir, written) = volume
                .get_node_parms(dir_id, FPFileBitmap::empty(), bitmap, &mut output)
                .await
                .unwrap();

            assert!(is_dir);
            assert_eq!(written, bitmap.response_len("mydir"), "directory {bitmap:?}");
            if bitmap.contains(FPDirectoryBitmap::LONG_NAME) {
                assert_name_fits(&output, bitmap.long_name_offset(), written, b"mydir");
            }
            // ProDOS Info is the last fixed field, and a directory's value is a
            // known constant, so it also pins the packing order. Matching lengths
            // alone would not notice two fields swapped.
            if bitmap.contains(FPDirectoryBitmap::PRODOS_INFO) {
                let at = bitmap.long_name_offset() - PRODOS_INFO_LEN;
                assert_eq!(
                    &output[at..at + PRODOS_INFO_LEN],
                    &ProdosInfo::DIRECTORY.to_bytes(),
                    "directory {bitmap:?}"
                );
            }
        }

        for bitmap in FPFileBitmap::all().iter().chain([FPFileBitmap::all()]) {
            let mut output = [0u8; 512];
            let (is_dir, written) = volume
                .get_node_parms(file_id, bitmap, FPDirectoryBitmap::empty(), &mut output)
                .await
                .unwrap();

            assert!(!is_dir);
            assert_eq!(written, bitmap.response_len("myfile.txt"), "file {bitmap:?}");
            if bitmap.contains(FPFileBitmap::LONG_NAME) {
                assert_name_fits(&output, bitmap.long_name_offset(), written, b"myfile.txt");
            }
        }
    }

    /// The same agreement seen from FPEnumerate, where a short write does more
    /// damage: entries are packed back to back, so one wrong length leaves every
    /// entry after it overlapping the one before.
    #[tokio::test]
    async fn enumerate_entries_are_the_length_they_declare() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("subdir")).await.unwrap();
        File::create(root_path.join("file1.txt")).await.unwrap();
        File::create(root_path.join("file2.txt")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;

        let enumerate_cmd = FPEnumerate {
            volume_id: 1,
            directory_id: 2,
            file_bitmap: FPFileBitmap::all(),
            directory_bitmap: FPDirectoryBitmap::all(),
            req_count: 10,
            start_index: 1,
            max_reply_size: 1024,
            path: "".into(),
        };

        let mut output = [0u8; 1024];
        let total = volume.enumerate(enumerate_cmd, &mut output).await.unwrap();

        let count = u16::from_be_bytes(output[0..2].try_into().unwrap());
        assert_eq!(count, 3);

        // Walk the reply the way a client does, by each entry's declared length.
        let mut offset = 2usize;
        let mut names = Vec::new();
        for _ in 0..count {
            let entry_len = output[offset] as usize;
            let is_dir = output[offset + 1] == u8::from(FileType::Directory);
            let parms = &output[offset + 2..offset + entry_len];

            let name_offset = if is_dir {
                FPDirectoryBitmap::all().long_name_offset()
            } else {
                FPFileBitmap::all().long_name_offset()
            };
            let name_len = parms[name_offset] as usize;
            names.push(
                String::from_utf8_lossy(&parms[name_offset + 1..name_offset + 1 + name_len])
                    .into_owned(),
            );

            offset += entry_len;
        }

        assert_eq!(
            offset, total,
            "walking the declared entry lengths must land on the end of the reply"
        );
        names.sort();
        assert_eq!(names, vec!["file1.txt", "file2.txt", "subdir"]);
    }

    /// Finder Info is the only place we keep a type, so a ProDOS client's file
    /// type has to survive the trip out to the xattr store and back.
    #[tokio::test]
    async fn file_prodos_info_round_trips_through_finder_info() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("prog")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("prog")).await.unwrap();

        for (prodos, fd_type) in [
            // Has a Finder equivalent.
            (ProdosInfo { file_type: 0xB3, aux_type: 0 }, *b"PS16"),
            // Doesn't, so it packs into the type to keep the aux type.
            (ProdosInfo { file_type: 0x32, aux_type: 0x5775 }, *b"p2Wu"),
        ] {
            volume
                .set_node_parms(
                    node_id,
                    FPFileBitmap::PRODOS_INFO,
                    FPDirectoryBitmap::empty(),
                    &prodos.to_bytes(),
                )
                .await
                .unwrap();

            let mut output = [0u8; 256];
            volume
                .get_node_parms(
                    node_id,
                    FPFileBitmap::FINDER_INFO | FPFileBitmap::PRODOS_INFO,
                    FPDirectoryBitmap::empty(),
                    &mut output,
                )
                .await
                .unwrap();

            assert_eq!(&output[0..4], &fd_type, "Finder type for {prodos:?}");
            assert_eq!(&output[4..8], b"pdos");
            assert_eq!(
                ProdosInfo::from_bytes(output[32..38].try_into().unwrap()),
                prodos
            );
        }
    }

    /// Directories carry a fixed ProDOS type, and the spec calls for
    /// afpAccessDenied on any attempt to change it.
    #[tokio::test]
    async fn directory_prodos_type_is_fixed() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        tokio::fs::create_dir(root_path.join("mydir")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("mydir")).await.unwrap();

        let mut output = [0u8; 256];
        volume
            .get_node_parms(
                node_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::PRODOS_INFO,
                &mut output,
            )
            .await
            .unwrap();
        assert_eq!(&output[..6], &ProdosInfo::DIRECTORY.to_bytes());

        let rejected = ProdosInfo { file_type: 0x04, aux_type: 0 }.to_bytes();
        assert_eq!(
            volume
                .set_node_parms(
                    node_id,
                    FPFileBitmap::empty(),
                    FPDirectoryBitmap::PRODOS_INFO,
                    &rejected,
                )
                .await,
            Err(AfpError::AccessDenied)
        );

        // $0F with any aux type is accepted; the aux type has nowhere to be kept.
        let accepted = ProdosInfo { file_type: 0x0F, aux_type: 0x1234 }.to_bytes();
        volume
            .set_node_parms(
                node_id,
                FPFileBitmap::empty(),
                FPDirectoryBitmap::PRODOS_INFO,
                &accepted,
            )
            .await
            .unwrap();
    }

    /// The mirror of the length invariant on the way in: parameters arrive packed
    /// in bit order, so a field that doesn't advance the cursor by its own width
    /// makes every field after it parse from the wrong offset.
    #[tokio::test]
    async fn set_parms_consumes_every_field_in_the_block() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().to_path_buf();
        File::create(root_path.join("doc")).await.unwrap();

        let mut volume = make_test_volume("TestVol".to_string(), root_path).await;
        let node_id = volume.resolve_node_lazy(2, Path::new("doc")).await.unwrap();

        let bitmap = FPFileBitmap::ATTRIBUTES
            | FPFileBitmap::CREATE_DATE
            | FPFileBitmap::MODIFICATION_DATE
            | FPFileBitmap::BACKUP_DATE
            | FPFileBitmap::FINDER_INFO
            | FPFileBitmap::PRODOS_INFO;

        let mut params = Vec::new();
        params.extend_from_slice(&0u16.to_be_bytes());
        params.extend_from_slice(&[0u8; 12]); // the three dates
        let mut finder_info = [0u8; 32];
        finder_info[0..4].copy_from_slice(b"BINA");
        finder_info[4..8].copy_from_slice(b"pdos");
        params.extend_from_slice(&finder_info);
        params.extend_from_slice(&ProdosInfo { file_type: 0x04, aux_type: 0 }.to_bytes());

        volume
            .set_node_parms(node_id, bitmap, FPDirectoryBitmap::empty(), &params)
            .await
            .unwrap();

        let mut output = [0u8; 256];
        volume
            .get_node_parms(
                node_id,
                FPFileBitmap::FINDER_INFO,
                FPDirectoryBitmap::empty(),
                &mut output,
            )
            .await
            .unwrap();

        // ProDOS Info is the last field, so it wins over the Finder Info in the
        // same block. 'BINA' is what a drifting cursor leaves behind.
        assert_eq!(&output[0..4], b"TEXT");

        // A bitmap describing more than the client actually sent is an error, not
        // a panic.
        assert_eq!(
            volume
                .set_node_parms(node_id, bitmap, FPDirectoryBitmap::empty(), &params[..20])
                .await,
            Err(AfpError::ParamError)
        );
    }
}
