import 'dart:convert';

import 'package:material_ui/material_ui.dart';

enum QrEccLevel { l, m }

class QrMatrix {
  QrMatrix({required this.version, required this.size, required this.modules});

  final int version;
  final int size;
  final List<List<bool>> modules;

  bool isDark(int row, int col) => modules[row][col];
}

/// Pure-Dart compact QR Code encoder (Byte mode, ECC L/M, versions 1–10).
class QrCodeEncoder {
  // Total data codewords per version (1..10) for ECC L and M.
  static const List<int> _dataCwL = [0, 19, 34, 55, 80, 108, 136, 156, 194, 232, 274];
  static const List<int> _dataCwM = [0, 16, 28, 44, 64, 86, 108, 124, 154, 182, 216];

  // EC codewords per block per version (1..10).
  static const List<int> _ecPerBlockL = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18];
  static const List<int> _ecPerBlockM = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];

  // Block counts: [group1Blocks, group1DataCw, group2Blocks, group2DataCw]
  static const List<List<int>> _blocksL = [
    [],
    [1, 19, 0, 0],
    [1, 34, 0, 0],
    [1, 55, 0, 0],
    [1, 80, 0, 0],
    [1, 108, 0, 0],
    [2, 68, 0, 0],
    [2, 78, 0, 0],
    [2, 97, 0, 0],
    [2, 116, 0, 0],
    [2, 68, 2, 69],
  ];

  static const List<List<int>> _blocksM = [
    [],
    [1, 16, 0, 0],
    [1, 28, 0, 0],
    [1, 44, 0, 0],
    [2, 32, 0, 0],
    [2, 43, 0, 0],
    [4, 27, 0, 0],
    [4, 31, 0, 0],
    [2, 38, 2, 39],
    [3, 36, 2, 37],
    [4, 43, 1, 44],
  ];

  static const List<List<int>> _alignmentPositions = [
    [],
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
  ];

  static const List<int> _versionInfoBits = [
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0x07C94,
    0x085BC,
    0x09A99,
    0x0A4D3,
  ];

  static QrMatrix encode(String text, {QrEccLevel ecc = QrEccLevel.m}) {
    final data = utf8.encode(text);
    final capacities = ecc == QrEccLevel.l ? _dataCwL : _dataCwM;

    int version = 0;
    for (var v = 1; v <= 10; v++) {
      final headerBits = v <= 9 ? 12 : 20; // 4-bit mode + 8/16-bit len
      final neededBytes = ((headerBits + data.length * 8 + 7) ~/ 8);
      if (neededBytes <= capacities[v]) {
        version = v;
        break;
      }
    }
    if (version == 0) {
      throw ArgumentError('QR data too long (${data.length} bytes, max ${capacities[10] - 3})');
    }

    final totalDataCw = capacities[version];
    final bitBuf = <int>[];
    void appendBits(int value, int count) {
      for (var i = count - 1; i >= 0; i--) {
        bitBuf.add((value >> i) & 1);
      }
    }

    // Byte mode
    appendBits(0x4, 4);
    appendBits(data.length, version <= 9 ? 8 : 16);
    for (final b in data) {
      appendBits(b, 8);
    }

    final maxBits = totalDataCw * 8;
    final term = (maxBits - bitBuf.length).clamp(0, 4);
    for (var i = 0; i < term; i++) {
      bitBuf.add(0);
    }
    while (bitBuf.length % 8 != 0) {
      bitBuf.add(0);
    }

    final codewords = <int>[];
    for (var i = 0; i < bitBuf.length; i += 8) {
      var byte = 0;
      for (var j = 0; j < 8; j++) {
        byte = (byte << 1) | bitBuf[i + j];
      }
      codewords.add(byte);
    }
    var padIdx = 0;
    while (codewords.length < totalDataCw) {
      codewords.add(padIdx.isEven ? 0xEC : 0x11);
      padIdx++;
    }

    final spec = ecc == QrEccLevel.l ? _blocksL[version] : _blocksM[version];
    final ecLen = ecc == QrEccLevel.l ? _ecPerBlockL[version] : _ecPerBlockM[version];
    final interleaved = _interleaveBlocks(codewords, spec, ecLen);

    final size = 17 + version * 4;
    final base = List.generate(size, (_) => List<bool>.filled(size, false));
    final isFunc = List.generate(size, (_) => List<bool>.filled(size, false));

    void setFunc(int r, int c, bool dark) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      base[r][c] = dark;
      isFunc[r][c] = true;
    }

    void drawFinder(int r0, int c0) {
      for (var dr = -1; dr <= 7; dr++) {
        for (var dc = -1; dc <= 7; dc++) {
          final r = r0 + dr;
          final c = c0 + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          final inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          final border = dr == 0 || dr == 6 || dc == 0 || dc == 6;
          final center = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          setFunc(r, c, inOuter && (border || center));
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Alignment patterns
    final aligns = _alignmentPositions[version];
    for (final ar in aligns) {
      for (final ac in aligns) {
        if (isFunc[ar][ac]) continue;
        for (var dr = -2; dr <= 2; dr++) {
          for (var dc = -2; dc <= 2; dc++) {
            final dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
            setFunc(ar + dr, ac + dc, dark);
          }
        }
      }
    }

    // Timing patterns
    for (var i = 8; i < size - 8; i++) {
      if (!isFunc[6][i]) setFunc(6, i, i.isEven);
      if (!isFunc[i][6]) setFunc(i, 6, i.isEven);
    }

    // Reserve format info + dark module
    for (var i = 0; i < 9; i++) {
      if (!isFunc[8][i]) setFunc(8, i, false);
      if (!isFunc[i][8]) setFunc(i, 8, false);
    }
    for (var i = 0; i < 8; i++) {
      if (!isFunc[8][size - 1 - i]) setFunc(8, size - 1 - i, false);
      if (!isFunc[size - 1 - i][8]) setFunc(size - 1 - i, 8, false);
    }
    setFunc(size - 8, 8, true);

    // Version info (v7+)
    if (version >= 7) {
      final vBits = _versionInfoBits[version];
      for (var i = 0; i < 18; i++) {
        final dark = ((vBits >> i) & 1) == 1;
        final a = size - 11 + (i % 3);
        final b = i ~/ 3;
        setFunc(a, b, dark);
        setFunc(b, a, dark);
      }
    }

    // Place data bits in zig-zag columns
    final dataBits = <bool>[];
    for (final cw in interleaved) {
      for (var i = 7; i >= 0; i--) {
        dataBits.add(((cw >> i) & 1) == 1);
      }
    }
    var bitIdx = 0;
    var upward = true;
    for (var col = size - 1; col >= 1; col -= 2) {
      if (col == 6) col--;
      for (var step = 0; step < size; step++) {
        final row = upward ? size - 1 - step : step;
        for (var dx = 0; dx < 2; dx++) {
          final c = col - dx;
          if (!isFunc[row][c]) {
            base[row][c] = bitIdx < dataBits.length ? dataBits[bitIdx] : false;
            bitIdx++;
          }
        }
      }
      upward = !upward;
    }

    // Select lowest-penalty mask
    var bestPenalty = 1 << 30;
    List<List<bool>>? bestModules;
    for (var mask = 0; mask < 8; mask++) {
      final cand = List.generate(
        size,
        (r) => List.generate(size, (c) {
          if (isFunc[r][c]) return base[r][c];
          final invert = _maskBit(mask, r, c);
          return invert ? !base[r][c] : base[r][c];
        }),
      );
      _applyFormatInfo(cand, size, ecc, mask);
      final p = _penaltyScore(cand, size);
      if (p < bestPenalty) {
        bestPenalty = p;
        bestModules = cand;
      }
    }

    return QrMatrix(version: version, size: size, modules: bestModules!);
  }

  static bool _maskBit(int mask, int r, int c) {
    switch (mask) {
      case 0:
        return (r + c) % 2 == 0;
      case 1:
        return r % 2 == 0;
      case 2:
        return c % 3 == 0;
      case 3:
        return (r + c) % 3 == 0;
      case 4:
        return ((r ~/ 2) + (c ~/ 3)) % 2 == 0;
      case 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0;
      case 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0;
      default:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0;
    }
  }

  static void _applyFormatInfo(List<List<bool>> m, int size, QrEccLevel ecc, int mask) {
    final eccBits = ecc == QrEccLevel.l ? 1 : 0; // L=01, M=00
    final data = (eccBits << 3) | mask;
    var rem = data << 10;
    for (var i = 4; i >= 0; i--) {
      if (((rem >> (i + 10)) & 1) != 0) {
        rem ^= 0x537 << i;
      }
    }
    final bits = ((data << 10) | rem) ^ 0x5412;

    for (var i = 0; i <= 5; i++) {
      m[8][i] = ((bits >> i) & 1) == 1;
    }
    m[8][7] = ((bits >> 6) & 1) == 1;
    m[8][8] = ((bits >> 7) & 1) == 1;
    m[7][8] = ((bits >> 8) & 1) == 1;
    for (var i = 9; i < 15; i++) {
      m[14 - i][8] = ((bits >> i) & 1) == 1;
    }

    for (var i = 0; i < 8; i++) {
      m[8][size - 1 - i] = ((bits >> i) & 1) == 1;
    }
    for (var i = 8; i < 15; i++) {
      m[size - 15 + i][8] = ((bits >> i) & 1) == 1;
    }
    m[size - 8][8] = true;
  }

  static int _penaltyScore(List<List<bool>> m, int size) {
    var score = 0;
    for (var r = 0; r < size; r++) {
      var run = 1;
      for (var c = 1; c < size; c++) {
        if (m[r][c] == m[r][c - 1]) {
          run++;
        } else {
          if (run >= 5) score += 3 + (run - 5);
          run = 1;
        }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (var c = 0; c < size; c++) {
      var run = 1;
      for (var r = 1; r < size; r++) {
        if (m[r][c] == m[r - 1][c]) {
          run++;
        } else {
          if (run >= 5) score += 3 + (run - 5);
          run = 1;
        }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (var r = 0; r < size - 1; r++) {
      for (var c = 0; c < size - 1; c++) {
        final v = m[r][c];
        if (v == m[r][c + 1] && v == m[r + 1][c] && v == m[r + 1][c + 1]) {
          score += 3;
        }
      }
    }
    return score;
  }

  static List<int> _interleaveBlocks(List<int> data, List<int> spec, int ecLen) {
    final g1Count = spec[0];
    final g1Len = spec[1];
    final g2Count = spec[2];
    final g2Len = spec[3];

    final dataBlocks = <List<int>>[];
    final ecBlocks = <List<int>>[];
    var offset = 0;

    for (var i = 0; i < g1Count; i++) {
      final blk = data.sublist(offset, offset + g1Len);
      offset += g1Len;
      dataBlocks.add(blk);
      ecBlocks.add(_rsCompute(blk, ecLen));
    }
    for (var i = 0; i < g2Count; i++) {
      final blk = data.sublist(offset, offset + g2Len);
      offset += g2Len;
      dataBlocks.add(blk);
      ecBlocks.add(_rsCompute(blk, ecLen));
    }

    final maxDataLen = g2Len > g1Len ? g2Len : g1Len;
    final out = <int>[];
    for (var i = 0; i < maxDataLen; i++) {
      for (final blk in dataBlocks) {
        if (i < blk.length) out.add(blk[i]);
      }
    }
    for (var i = 0; i < ecLen; i++) {
      for (final ec in ecBlocks) {
        out.add(ec[i]);
      }
    }
    return out;
  }

  static int _gfMul(int x, int y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) {
      z = (z << 1) ^ (((z >> 7) & 1) * 0x11D);
      z ^= (((y >> i) & 1) * x);
    }
    return z;
  }

  static List<int> _rsGenerator(int degree) {
    var poly = List<int>.filled(degree, 0);
    poly[degree - 1] = 1;
    var root = 1;
    for (var i = 0; i < degree; i++) {
      for (var j = 0; j < degree; j++) {
        poly[j] = _gfMul(poly[j], root);
        if (j + 1 < degree) {
          poly[j] ^= poly[j + 1];
        }
      }
      root = _gfMul(root, 0x02);
    }
    return poly;
  }

  static List<int> _rsCompute(List<int> data, int ecLen) {
    final gen = _rsGenerator(ecLen);
    final rem = List<int>.filled(ecLen, 0, growable: true);
    for (final byte in data) {
      final factor = byte ^ rem[0];
      rem.removeAt(0);
      rem.add(0);
      for (var i = 0; i < ecLen; i++) {
        rem[i] ^= _gfMul(gen[i], factor);
      }
    }
    return rem;
  }
}

class QrCodeWidget extends StatelessWidget {
  const QrCodeWidget({
    super.key,
    required this.data,
    this.size = 180,
    this.ecc = QrEccLevel.m,
    this.foreground = Colors.black,
    this.background = Colors.white,
  });

  final String data;
  final double size;
  final QrEccLevel ecc;
  final Color foreground;
  final Color background;

  @override
  Widget build(BuildContext context) {
    QrMatrix? matrix;
    try {
      matrix = QrCodeEncoder.encode(data, ecc: ecc);
    } catch (_) {
      return SizedBox(
        width: size,
        height: size,
        child: const Center(child: Text('QR unavailable')),
      );
    }
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(12),
      ),
      clipBehavior: Clip.antiAlias,
      child: CustomPaint(
        size: Size(size, size),
        painter: _QrPainter(matrix: matrix, foreground: foreground, background: background),
      ),
    );
  }
}

class _QrPainter extends CustomPainter {
  const _QrPainter({
    required this.matrix,
    required this.foreground,
    required this.background,
  });

  final QrMatrix matrix;
  final Color foreground;
  final Color background;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawRect(Offset.zero & size, Paint()..color = background);
    const quiet = 3;
    final total = matrix.size + quiet * 2;
    final moduleSize = size.width / total;
    final paint = Paint()..color = foreground;
    for (var r = 0; r < matrix.size; r++) {
      for (var c = 0; c < matrix.size; c++) {
        if (!matrix.isDark(r, c)) continue;
        canvas.drawRect(
          Rect.fromLTWH(
            (c + quiet) * moduleSize,
            (r + quiet) * moduleSize,
            moduleSize + 0.35,
            moduleSize + 0.35,
          ),
          paint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrPainter oldDelegate) {
    return oldDelegate.matrix != matrix ||
        oldDelegate.foreground != foreground ||
        oldDelegate.background != background;
  }
}
