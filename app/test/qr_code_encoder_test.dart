import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/ui/qr_code_widget.dart';

void main() {
  test('QrCodeEncoder generates valid matrix dimensions and finder patterns', () {
    final matrix = QrCodeEncoder.encode('https://192.168.1.50:8443/#join=abc&t=xyz');
    expect(matrix.version, inInclusiveRange(1, 10));
    expect(matrix.size, 17 + matrix.version * 4);

    // Top-left finder pattern center (3,3) is dark, separator (7,0..7) is light.
    expect(matrix.isDark(0, 0), isTrue);
    expect(matrix.isDark(3, 3), isTrue);
    expect(matrix.isDark(1, 1), isFalse);
    expect(matrix.isDark(7, 0), isFalse);

    // Dark module is always set at (size - 8, 8).
    expect(matrix.isDark(matrix.size - 8, 8), isTrue);
  });
}
