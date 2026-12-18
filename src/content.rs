//! Logical APFS file content over an acquired container's stored bytes.
use crate::{
    APFS, FsTree, INODE_HAS_UNCOMPRESSED_SIZE, InodeVal, XattrRecord, XattrStorage,
    content_range::{CompressedFile, Source},
    decmpfs::{self, DecodeLimits, Storage},
    is_dir_mode,
};
use std::{
    error::Error,
    io::{Read, Seek},
};

const MAX_READ_BYTES: u64 = 512 * 1024 * 1024;
const INLINE_LIMIT: u64 = 8 * 1024 * 1024;

enum Content {
    Plain(Source),
    Compressed(CompressedFile),
}

/// An opened logical file, including its resolved extents and decoded-chunk cache.
///
/// Open against a volume's [`FsTree`], then read using the same acquired APFS
/// container. Compressed payloads are decoded; APFS cryptographic decryption is
/// not performed. Acquisition bytes and retained crypto IDs are left unchanged.
/// Whole-file and individual range allocations are limited to 512 MiB. Inline
/// compression is limited to 8 MiB; resource-fork content is decoded a chunk at
/// a time, so small reads from larger files remain bounded.
pub struct FileReader {
    container_uuid: [u8; 16],
    block_size: u64,
    size: u64,
    content: Content,
}

impl FileReader {
    /// Resolve file xattrs and open logical content for an inode in `tree`.
    pub fn open<T: Read + Seek>(
        apfs: &mut APFS<T>,
        tree: &FsTree,
        inode_id: u64,
        inode: &InodeVal,
    ) -> Result<Self, Box<dyn Error>> {
        let mut xattrs = tree.xattrs_for_inode(apfs, inode_id)?;
        if xattrs.is_empty() && inode.private_id != 0 && inode.private_id != inode_id {
            xattrs = tree.xattrs_for_inode(apfs, inode.private_id)?;
        }
        Self::open_with_xattrs(apfs, tree, inode_id, inode, &xattrs)
    }

    /// Open using xattr descriptors already resolved for this inode or its
    /// private ID. Stream-backed values remain lazy. Descriptors from another
    /// inode are rejected. This avoids repeating lookups during inventory reads.
    pub fn open_with_xattrs<T: Read + Seek>(
        apfs: &mut APFS<T>,
        tree: &FsTree,
        inode_id: u64,
        inode: &InodeVal,
        xattrs: &[XattrRecord],
    ) -> Result<Self, Box<dyn Error>> {
        if is_dir_mode(inode.mode) {
            return Err("requested file content for an APFS directory".into());
        }
        if xattrs
            .iter()
            .any(|record| record.owner_id != inode_id && record.owner_id != inode.private_id)
        {
            return Err("APFS xattrs do not belong to the requested inode".into());
        }
        let block_size = apfs.block_size_u64();
        let (size, content) = if let Some(record) =
            xattrs.iter().find(|r| r.name == "com.apple.decmpfs")
        {
            let source = xattr_source(apfs, tree, record)?;
            let header_bytes = source.read(&mut apfs.body, block_size, 0, decmpfs::HEADER_LEN)?;
            let header = decmpfs::parse_header(
                &header_bytes,
                DecodeLimits {
                    max_uncompressed_size: u64::MAX,
                    ..DecodeLimits::default()
                },
            )?;
            let compressed = match header.compression.storage {
                Storage::Inline => {
                    if source.size() > INLINE_LIMIT || header.uncompressed_size > INLINE_LIMIT {
                        return Err(
                            "inline APFS compression exceeds the 8 MiB bounded-reader limit".into(),
                        );
                    }
                    let length = usize::try_from(source.size())
                        .map_err(|_| "APFS xattr size does not fit usize")?;
                    let bytes = source.read(&mut apfs.body, block_size, 0, length)?;
                    CompressedFile::Inline(decmpfs::decompress_decmpfs(&bytes, None)?)
                }
                Storage::ResourceFork => {
                    let record = xattrs
                        .iter()
                        .find(|r| r.name == "com.apple.ResourceFork")
                        .ok_or("missing APFS resource fork")?;
                    let source = xattr_source(apfs, tree, record)?;
                    let ranges = decmpfs::resource_ranges(
                        header.compression,
                        header.uncompressed_size,
                        source.size(),
                        |offset, length| {
                            source
                                .read(&mut apfs.body, block_size, offset, length)
                                .map_err(|error| error.to_string())
                        },
                    )?;
                    CompressedFile::Resource {
                        compression: header.compression,
                        size: header.uncompressed_size,
                        source,
                        ranges,
                        cache: None,
                    }
                }
            };
            (header.uncompressed_size, Content::Compressed(compressed))
        } else {
            if inode.is_compressed() {
                return Err("compressed APFS file has no decmpfs attribute".into());
            }
            let mut extents = tree.file_extents(apfs, inode_id)?;
            if extents.is_empty() && inode.private_id != 0 && inode.private_id != inode_id {
                extents = tree.file_extents(apfs, inode.private_id)?;
            }
            let declared = if inode.internal_flags & INODE_HAS_UNCOMPRESSED_SIZE != 0 {
                inode.uncompressed_size
            } else {
                inode
                    .dstream
                    .as_ref()
                    .map(|stream| stream.size)
                    .unwrap_or(inode.uncompressed_size)
            };
            let size = if declared > 0 {
                declared
            } else {
                extents.iter().try_fold(0u64, |end, extent| {
                    extent
                        .logical_addr
                        .checked_add(extent.length_bytes)
                        .map(|next| end.max(next))
                        .ok_or("APFS extent coverage overflow")
                })?
            };
            (size, Content::Plain(Source::stream(size, extents)?))
        };
        Ok(Self {
            container_uuid: apfs.nx.uuid,
            block_size,
            size,
            content,
        })
    }

    /// Logical byte length, using the compression header for compressed files.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Read a logical byte range, clipped at EOF. Errors include unsupported
    /// compression, malformed metadata, truncated source bytes and oversized
    /// requests. The underlying error type, including `DecmpfsError`, is retained.
    pub fn read_range<T: Read + Seek>(
        &mut self,
        apfs: &mut APFS<T>,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        if apfs.nx.uuid != self.container_uuid || apfs.block_size_u64() != self.block_size {
            return Err("APFS file reader belongs to a different container".into());
        }
        let length = self.size.saturating_sub(offset).min(length as u64);
        if length > MAX_READ_BYTES {
            return Err("APFS range read exceeds the 512 MiB allocation limit".into());
        }
        let length = usize::try_from(length).map_err(|_| "APFS read length does not fit usize")?;
        match &mut self.content {
            Content::Plain(source) => source.read(&mut apfs.body, self.block_size, offset, length),
            Content::Compressed(source) => {
                source.read(&mut apfs.body, self.block_size, offset, length)
            }
        }
    }

    /// Read the complete logical file, refusing files larger than 512 MiB.
    pub fn read_all<T: Read + Seek>(
        &mut self,
        apfs: &mut APFS<T>,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        if self.size > MAX_READ_BYTES {
            return Err("APFS whole-file read exceeds the 512 MiB allocation limit".into());
        }
        let length = usize::try_from(self.size).map_err(|_| "APFS file size does not fit usize")?;
        self.read_range(apfs, 0, length)
    }
}

fn xattr_source<T: Read + Seek>(
    apfs: &mut APFS<T>,
    tree: &FsTree,
    record: &XattrRecord,
) -> Result<Source, Box<dyn Error>> {
    match &record.storage {
        XattrStorage::Embedded { data } => Ok(Source::Embedded(data.clone())),
        XattrStorage::Unknown { .. } => Err("unsupported APFS xattr storage".into()),
        XattrStorage::DataStream {
            xattr_obj_id,
            dstream,
        } => Ok(Source::stream(
            dstream.size,
            tree.file_extents(apfs, *xattr_obj_id)?,
        )?),
    }
}
