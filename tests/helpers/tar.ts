import { gzipSync } from 'node:zlib'

/** Minimal ustar archive with files under package/, as npm tarballs have. */
export function buildTar(files: Array<{ name: string; content: string }>): Buffer {
  const blocks: Buffer[] = []

  for (const file of files) {
    const contentBuf = Buffer.from(file.content, 'utf-8')
    const header = Buffer.alloc(512)

    // Filename (bytes 0-99)
    header.write(`package/${file.name}`, 0, 100, 'utf-8')

    // File mode (bytes 100-107): 0000644
    header.write('0000644\0', 100, 8, 'utf-8')

    // Owner/group IDs (bytes 108-123): zeros
    header.write('0000000\0', 108, 8, 'utf-8')
    header.write('0000000\0', 116, 8, 'utf-8')

    // File size in octal (bytes 124-135)
    const sizeOctal = contentBuf.length.toString(8).padStart(11, '0')
    header.write(sizeOctal + '\0', 124, 12, 'utf-8')

    // Modification time (bytes 136-147): zeros
    header.write('00000000000\0', 136, 12, 'utf-8')

    // Type flag (byte 156): '0' = regular file
    header[156] = 48 // ASCII '0'

    // Checksum (bytes 148-155): compute over header with checksum field as spaces
    header.fill(0x20, 148, 156) // spaces for checksum calculation
    let checksum = 0
    for (let i = 0; i < 512; i++) {
      checksum += header[i]
    }
    const checksumStr = checksum.toString(8).padStart(6, '0') + '\0 '
    header.write(checksumStr, 148, 8, 'utf-8')

    blocks.push(header)
    blocks.push(contentBuf)

    // Pad to 512-byte boundary
    const remainder = contentBuf.length % 512
    if (remainder > 0) {
      blocks.push(Buffer.alloc(512 - remainder))
    }
  }

  // End-of-archive: two 512-byte blocks of zeros
  blocks.push(Buffer.alloc(1024))

  return Buffer.concat(blocks)
}

export function tgz(files: Array<{ name: string; content: string }>): Buffer {
  return gzipSync(buildTar(files))
}
