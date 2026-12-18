use exhume_apfs::{APFS, FileReader, INODE_HAS_UNCOMPRESSED_SIZE, JKey};
use std::{
    io::Cursor,
    process::{Command, Stdio},
};

const BLOCK: usize = 4096;
const PAYLOAD: &[u8] = b"logical APFS content\0with binary bytes\xff";

fn leaf(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0; BLOCK];
    b[0x20..0x22].copy_from_slice(&3u16.to_le_bytes());
    b[0x24..0x28].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    b[0x2a..0x2c].copy_from_slice(&((entries.len() * 8) as u16).to_le_bytes());
    let keys = 0x38 + entries.len() * 8;
    let footer = BLOCK - 40;
    let (mut key_offset, mut value_offset) = (0usize, 0usize);
    for (index, (key, value)) in entries.iter().enumerate() {
        value_offset += value.len();
        let at = 0x38 + index * 8;
        for (slot, word) in [key_offset, key.len(), value_offset, value.len()]
            .into_iter()
            .enumerate()
        {
            b[at + slot * 2..at + slot * 2 + 2].copy_from_slice(&(word as u16).to_le_bytes());
        }
        b[keys + key_offset..keys + key_offset + key.len()].copy_from_slice(key);
        b[footer - value_offset..footer - value_offset + value.len()].copy_from_slice(value);
        key_offset += key.len();
    }
    assert!(keys + key_offset < footer - value_offset);
    b[footer..footer + 4].copy_from_slice(&2u32.to_le_bytes());
    b[footer + 4..footer + 8].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    b
}

fn inode(id: u64, directory: bool, compressed: bool) -> Vec<u8> {
    let mut value = vec![0; 92];
    value[..8].copy_from_slice(&(if directory { 1u64 } else { 2u64 }).to_le_bytes());
    value[8..16].copy_from_slice(&id.to_le_bytes());
    value[80..82]
        .copy_from_slice(&(if directory { 0o040755u16 } else { 0o100644u16 }).to_le_bytes());
    if !directory {
        value[84..92].copy_from_slice(&(PAYLOAD.len() as u64).to_le_bytes());
    }
    if compressed {
        value[48..56].copy_from_slice(&INODE_HAS_UNCOMPRESSED_SIZE.to_le_bytes());
        value[68..72].copy_from_slice(&0x20u32.to_le_bytes());
    }
    value
}

fn xattr(name: &str, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut key = JKey::to_bytes(42, 4).to_vec();
    key.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    key.extend_from_slice(name.as_bytes());
    key.push(0);
    let mut value = 2u16.to_le_bytes().to_vec();
    value.extend_from_slice(&(data.len() as u16).to_le_bytes());
    value.extend_from_slice(data);
    (key, value)
}

fn image(kind: Option<u32>) -> Vec<u8> {
    let mut blocks = vec![vec![0; BLOCK]; 6];
    let nx = &mut blocks[0];
    nx[0x20..0x24].copy_from_slice(b"NXSB");
    nx[0x24..0x28].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    nx[0x28..0x30].copy_from_slice(&6u64.to_le_bytes());
    nx[0x60..0x68].copy_from_slice(&2u64.to_le_bytes());
    nx[0x6c..0x70].copy_from_slice(&1u32.to_le_bytes());
    nx[0x78..0x80].copy_from_slice(&1u64.to_le_bytes());
    nx[0xa0..0xa8].copy_from_slice(&7u64.to_le_bytes());
    nx[0xb4..0xb8].copy_from_slice(&1u32.to_le_bytes());
    nx[0xb8..0xc0].copy_from_slice(&1u64.to_le_bytes());
    let vol = &mut blocks[1];
    vol[0x10..0x18].copy_from_slice(&1u64.to_le_bytes());
    vol[0x20..0x24].copy_from_slice(b"APSB");
    vol[0x80..0x88].copy_from_slice(&2u64.to_le_bytes());
    vol[0x88..0x90].copy_from_slice(&10u64.to_le_bytes());
    blocks[2][0x30..0x38].copy_from_slice(&3u64.to_le_bytes());
    let mut omap_key = 10u64.to_le_bytes().to_vec();
    omap_key.extend_from_slice(&1u64.to_le_bytes());
    let mut mapping = vec![0; 16];
    mapping[4..8].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    mapping[8..].copy_from_slice(&4u64.to_le_bytes());
    blocks[3] = leaf(&[(omap_key, mapping)]);
    let mut dir_key = JKey::to_bytes(2, 9).to_vec();
    dir_key.extend_from_slice(&7u32.to_le_bytes());
    dir_key.extend_from_slice(b"sample\0");
    let mut dir_value = vec![0; 18];
    dir_value[..8].copy_from_slice(&42u64.to_le_bytes());
    dir_value[16..].copy_from_slice(&8u16.to_le_bytes());
    let mut entries = vec![
        (JKey::to_bytes(2, 3).to_vec(), inode(2, true, false)),
        (dir_key, dir_value),
        (
            JKey::to_bytes(42, 3).to_vec(),
            inode(42, false, kind.is_some()),
        ),
    ];
    if let Some(kind) = kind {
        let mut header = b"fpmc".to_vec();
        header.extend_from_slice(&kind.to_le_bytes());
        header.extend_from_slice(&(PAYLOAD.len() as u64).to_le_bytes());
        if kind == 13 {
            header.push(0xff);
            header.extend_from_slice(PAYLOAD);
        }
        if kind == 14 {
            let mut fork = 8u32.to_le_bytes().to_vec();
            fork.extend_from_slice(&((9 + PAYLOAD.len()) as u32).to_le_bytes());
            fork.push(0xff);
            fork.extend_from_slice(PAYLOAD);
            entries.push(xattr("com.apple.ResourceFork", &fork));
        }
        entries.push(xattr("com.apple.decmpfs", &header));
    } else {
        let mut key = JKey::to_bytes(42, 8).to_vec();
        key.extend_from_slice(&0u64.to_le_bytes());
        let mut value = (BLOCK as u64).to_le_bytes().to_vec();
        value.extend_from_slice(&5u64.to_le_bytes());
        value.extend_from_slice(&4u64.to_le_bytes());
        entries.push((key, value));
        blocks[5][..PAYLOAD.len()].copy_from_slice(PAYLOAD);
    }
    blocks[4] = leaf(&entries);
    blocks.concat()
}

#[test]
fn library_and_cli_dump_the_same_logical_bytes() {
    for kind in [None, Some(13), Some(14)] {
        let bytes = image(kind);
        let mut apfs = APFS::new(Cursor::new(bytes.clone())).unwrap();
        let volume = apfs.volumes[0].clone();
        let tree = apfs.open_fstree_for_volume(&volume).unwrap();
        let inode = tree.inode_by_id(&mut apfs, 42).unwrap().unwrap();
        let mut reader = FileReader::open(&mut apfs, &tree, 42, &inode).unwrap();
        assert_eq!(reader.read_all(&mut apfs).unwrap(), PAYLOAD);
        assert_eq!(reader.read_range(&mut apfs, 3, 7).unwrap(), &PAYLOAD[3..10]);
        assert!(
            reader
                .read_range(&mut apfs, PAYLOAD.len() as u64, 1)
                .unwrap()
                .is_empty()
        );
        let mut by_path = tree.open_file_by_path(&mut apfs, "/sample").unwrap();
        assert_eq!(by_path.read_all(&mut apfs).unwrap(), PAYLOAD);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.raw");
        std::fs::write(&path, bytes).unwrap();
        for json in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_exhume_apfs"));
            command.args([
                "--body",
                path.to_str().unwrap(),
                "--format",
                "raw",
                "--offset",
                "0",
                "--size",
                "48",
                "--inode",
                "42",
                "--dump",
                "--log-level",
                "error",
            ]);
            if json {
                command.arg("--json");
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, PAYLOAD);
        }
    }
}

#[test]
fn dump_failure_is_nonzero_and_never_emits_metadata_or_placeholder_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unsupported.raw");
    std::fs::write(&path, image(Some(5))).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_exhume_apfs"))
        .args([
            "-b",
            path.to_str().unwrap(),
            "-f",
            "raw",
            "-o",
            "0",
            "-s",
            "48",
            "--inode",
            "42",
            "--dump",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("generation-store"));
}

#[test]
fn dump_propagates_output_write_failure() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("evidence.raw");
    std::fs::write(&path, image(Some(14))).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_exhume_apfs"))
        .args([
            "-b",
            path.to_str().unwrap(),
            "-f",
            "raw",
            "-o",
            "0",
            "-s",
            "48",
            "--inode",
            "42",
            "--dump",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert!(!child.wait().unwrap().success());
}

#[test]
fn logical_reader_bounds_allocations_and_propagates_short_reads() {
    let mut apfs = APFS::new(Cursor::new(image(None))).unwrap();
    let volume = apfs.volumes[0].clone();
    let tree = apfs.open_fstree_for_volume(&volume).unwrap();
    let mut inode = tree.inode_by_id(&mut apfs, 42).unwrap().unwrap();
    inode.uncompressed_size = 512 * 1024 * 1024 + 1;
    let mut large = FileReader::open(&mut apfs, &tree, 42, &inode).unwrap();
    assert_eq!(large.read_range(&mut apfs, 0, 2).unwrap(), &PAYLOAD[..2]);
    assert!(large.read_all(&mut apfs).is_err());
    assert!(large.read_range(&mut apfs, 0, usize::MAX).is_err());
    apfs.nx.uuid[0] = 1;
    assert!(
        large
            .read_range(&mut apfs, 0, 1)
            .unwrap_err()
            .to_string()
            .contains("different container")
    );
    apfs.nx.uuid[0] = 0;
    inode.uncompressed_size = PAYLOAD.len() as u64;
    let mut short = FileReader::open(&mut apfs, &tree, 42, &inode).unwrap();
    apfs.body.get_mut().truncate(5 * BLOCK + PAYLOAD.len() - 1);
    let error = short.read_all(&mut apfs).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}
