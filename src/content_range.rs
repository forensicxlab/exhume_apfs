//! Bounded payload reads for APFS streams and AppleFSCompression.
//! Extents expose acquisition bytes without APFS decryption. Acquisition tools
//! can decrypt payloads while retaining crypto IDs, so those IDs do not gate reads.
use crate::{FileExtent, decmpfs};
use std::{
    error::Error,
    io::{Read, Seek, SeekFrom},
};

pub(crate) enum Source {
    Embedded(Vec<u8>),
    Stream { size: u64, extents: Vec<FileExtent> },
}
impl Source {
    pub(crate) fn size(&self) -> u64 {
        match self {
            Self::Embedded(data) => data.len() as u64,
            Self::Stream { size, .. } => *size,
        }
    }
    pub(crate) fn read<T: Read + Seek>(
        &self,
        body: &mut T,
        block_size: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let length = self.size().saturating_sub(offset).min(length as u64) as usize;
        if length == 0 {
            return Ok(Vec::new());
        }
        if let Self::Embedded(data) = self {
            return Ok(data[offset as usize..offset as usize + length].to_vec());
        }
        let Self::Stream { extents, .. } = self else {
            unreachable!()
        };
        let mut output = Vec::new();
        output.try_reserve_exact(length)?;
        output.resize(length, 0);
        let end = offset + length as u64;
        // Metadata is cached and sorted once; avoid walking all earlier extents.
        let first =
            extents.partition_point(|e| e.logical_addr.saturating_add(e.length_bytes) <= offset);
        for extent in &extents[first..] {
            if extent.logical_addr >= end {
                break;
            }
            let start = extent.logical_addr.max(offset);
            let stop = extent
                .logical_addr
                .checked_add(extent.length_bytes)
                .ok_or("extent overflow")?
                .min(end);
            if stop <= start || extent.phys_block_num == 0 {
                continue;
            }
            let physical = extent
                .phys_block_num
                .checked_mul(block_size)
                .and_then(|at| at.checked_add(start - extent.logical_addr))
                .ok_or("physical extent overflow")?;
            body.seek(SeekFrom::Start(physical))?;
            body.read_exact(&mut output[(start - offset) as usize..(stop - offset) as usize])?;
        }
        Ok(output)
    }
    pub(crate) fn stream(size: u64, mut extents: Vec<FileExtent>) -> Result<Self, Box<dyn Error>> {
        extents.sort_unstable_by_key(|e| e.logical_addr);
        let mut previous_end = 0;
        for extent in &extents {
            if extent.logical_addr < previous_end {
                return Err("overlapping APFS stream extents".into());
            }
            previous_end = extent
                .logical_addr
                .checked_add(extent.length_bytes)
                .ok_or("APFS extent overflow")?;
        }
        Ok(Self::Stream { size, extents })
    }
}

pub(crate) enum CompressedFile {
    Inline(Vec<u8>),
    Resource {
        compression: decmpfs::Compression,
        size: u64,
        source: Source,
        ranges: Vec<(u64, usize)>,
        cache: Option<(usize, Vec<u8>)>,
    },
}
impl CompressedFile {
    pub(crate) fn read<T: Read + Seek>(
        &mut self,
        body: &mut T,
        block_size: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        match self {
            Self::Inline(data) => {
                let start = offset.min(data.len() as u64) as usize;
                Ok(data[start..start.saturating_add(length).min(data.len())].to_vec())
            }
            Self::Resource {
                compression,
                size,
                source,
                ranges,
                cache,
            } => {
                let length = size.saturating_sub(offset).min(length as u64) as usize;
                let mut output = Vec::new();
                output.try_reserve_exact(length)?;
                while output.len() < length {
                    let at = offset + output.len() as u64;
                    let index = (at / decmpfs::CHUNK_SIZE as u64) as usize;
                    if cache.as_ref().is_none_or(|(cached, _)| *cached != index) {
                        let &(start, count) = ranges
                            .get(index)
                            .ok_or("APFS compressed chunk range is missing")?;
                        let bytes = source.read(body, block_size, start, count)?;
                        let expected = (*size - index as u64 * decmpfs::CHUNK_SIZE as u64)
                            .min(decmpfs::CHUNK_SIZE as u64)
                            as usize;
                        *cache = Some((
                            index,
                            decmpfs::decode_chunk(*compression, &bytes, expected)?,
                        ));
                    }
                    let data = &cache
                        .as_ref()
                        .ok_or("APFS decoded chunk cache is unavailable")?
                        .1;
                    let start = (at % decmpfs::CHUNK_SIZE as u64) as usize;
                    let available = data
                        .len()
                        .checked_sub(start)
                        .ok_or("APFS decoded chunk is shorter than its logical offset")?;
                    let count = (length - output.len()).min(available);
                    if count == 0 {
                        return Err("APFS decoded chunk makes no read progress".into());
                    }
                    output.extend_from_slice(&data[start..start + count]);
                }
                Ok(output)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn stream_range_spans_extents_sparse_holes_and_reports_short_reads() {
        let extents = vec![
            FileExtent {
                logical_addr: 0,
                phys_block_num: 1,
                length_bytes: 4,
                crypto_id: 0,
            },
            FileExtent {
                logical_addr: 6,
                phys_block_num: 3,
                length_bytes: 4,
                crypto_id: 0,
            },
        ];
        let source = Source::stream(10, extents).unwrap();
        let mut body = Cursor::new(b"----abcd----efgh".to_vec());
        assert_eq!(source.read(&mut body, 4, 2, 7).unwrap(), b"cd\0\0efg");
        body.get_mut().truncate(14);
        assert!(source.read(&mut body, 4, 6, 4).is_err());
    }
    #[test]
    fn stream_reads_acquisition_bytes_with_retained_crypto_metadata() {
        // Decrypted acquisitions can retain the original per-file crypto IDs.
        let payload = b"<?xml version=\"1.0\"?><plist><dict/></plist>";
        let source = Source::stream(
            payload.len() as u64,
            vec![FileExtent {
                logical_addr: 0,
                phys_block_num: 1,
                length_bytes: payload.len() as u64,
                crypto_id: 4,
            }],
        )
        .unwrap();
        let mut body = Cursor::new([b"----".as_slice(), payload].concat());
        assert_eq!(source.read(&mut body, 4, 0, usize::MAX).unwrap(), payload);
        assert_eq!(source.read(&mut body, 4, 2, 5).unwrap(), &payload[2..7]);
        assert!(
            source
                .read(&mut body, 4, payload.len() as u64, 1)
                .unwrap()
                .is_empty()
        );
        body.get_mut().truncate(8);
        assert!(source.read(&mut body, 4, 0, payload.len()).is_err());
    }
    #[test]
    fn stream_preserves_opaque_bytes_and_sparse_holes_with_crypto_metadata() {
        let payload = [0x81, 0xa2, 0x03, 0xff];
        let source = Source::stream(
            8,
            vec![
                FileExtent {
                    logical_addr: 0,
                    phys_block_num: 1,
                    length_bytes: 4,
                    crypto_id: 7,
                },
                FileExtent {
                    logical_addr: 4,
                    phys_block_num: 0,
                    length_bytes: 4,
                    crypto_id: 7,
                },
            ],
        )
        .unwrap();
        let mut body = Cursor::new([b"----".as_slice(), &payload].concat());
        // Reading stored bytes neither decrypts nor guesses whether they are plaintext.
        assert_eq!(
            source.read(&mut body, 4, 0, 8).unwrap(),
            [0x81, 0xa2, 0x03, 0xff, 0, 0, 0, 0]
        );
    }
    #[test]
    fn resource_ranges_cross_chunks_without_loading_whole_fork_and_cache_reuses_chunk() {
        let chunks = [vec![b'a'; decmpfs::CHUNK_SIZE], vec![b'b'; 23]];
        let size = chunks.iter().map(Vec::len).sum::<usize>();
        let first = 12usize;
        let second = first + chunks[0].len();
        let end = second + chunks[1].len();
        let mut bytes = Vec::new();
        for offset in [first, second, end] {
            bytes.extend_from_slice(&(offset as u32).to_le_bytes());
        }
        for chunk in chunks {
            bytes.extend_from_slice(&chunk);
        }
        let compression = decmpfs::classify(10).unwrap();
        let mut requests = Vec::new();
        let ranges = decmpfs::resource_ranges(
            compression,
            size as u64,
            bytes.len() as u64,
            |at, length| {
                requests.push((at, length));
                Ok(bytes[at as usize..at as usize + length].to_vec())
            },
        )
        .unwrap();
        assert_eq!(requests, [(0, 12)]);
        // Resource forks use the same acquisition-byte semantics as file data.
        let source_size = bytes.len() as u64;
        let mut body = Cursor::new([vec![0], bytes].concat());
        let mut file = CompressedFile::Resource {
            compression,
            size: size as u64,
            source: Source::stream(
                source_size,
                vec![FileExtent {
                    logical_addr: 0,
                    phys_block_num: 1,
                    length_bytes: source_size,
                    crypto_id: 7,
                }],
            )
            .unwrap(),
            ranges,
            cache: None,
        };
        assert_eq!(
            file.read(&mut body, 1, decmpfs::CHUNK_SIZE as u64 - 3, 8)
                .unwrap(),
            b"aaabbbbb"
        );
        let CompressedFile::Resource { cache, .. } = &file else {
            unreachable!()
        };
        assert_eq!(cache.as_ref().unwrap().0, 1);
        assert_eq!(cache.as_ref().unwrap().1.len(), 23);
        assert_eq!(file.read(&mut body, 1, size as u64 - 2, 8).unwrap(), b"bb");
    }
    #[test]
    fn malformed_tables_and_overlapping_extents_are_errors() {
        let compression = decmpfs::classify(10).unwrap();
        let table = [8u32.to_le_bytes(), 7u32.to_le_bytes()].concat();
        assert!(decmpfs::resource_ranges(compression, 1, 7, |_, _| Ok(table.clone())).is_err());
        assert!(
            Source::stream(
                10,
                vec![
                    FileExtent {
                        logical_addr: 0,
                        phys_block_num: 1,
                        length_bytes: 8,
                        crypto_id: 0
                    },
                    FileExtent {
                        logical_addr: 7,
                        phys_block_num: 2,
                        length_bytes: 2,
                        crypto_id: 0
                    }
                ]
            )
            .is_err()
        );
    }
}
