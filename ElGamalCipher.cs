using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace MontgomeryStairs
{
    public readonly struct ECPoint
    {
        public BigInteger X { get; }
        public BigInteger Y { get; }
        public bool IsInfinity { get; }

        public static ECPoint Infinity => new ECPoint(0, 0, true);

        public ECPoint(BigInteger x, BigInteger y, bool isInfinity = false)
        {
            X = x;
            Y = y;
            IsInfinity = isInfinity;
        }
    }

    public static class EccElGamalCipher
    {
        // Параметры кривой secp256k1: y^2 = x^3 + 7 (mod P)
        public static readonly BigInteger P = BigInteger.Parse("00FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", NumberStyles.HexNumber);
        public static readonly BigInteger A = 0;
        public static readonly BigInteger B = 7;
        public static readonly BigInteger N = BigInteger.Parse("00FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", NumberStyles.HexNumber);
        public static readonly ECPoint G = new ECPoint(
            BigInteger.Parse("0079BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", NumberStyles.HexNumber),
            BigInteger.Parse("00483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", NumberStyles.HexNumber)
        );

        private const int KoblitzShift = 256; // Сдвиг Коблица для кодирования байтов в координату X
        private const int BlockSize = 28;     // Размер блока сообщения (28 байт = 224 бита < 256 бит)

        private static BigInteger Mod(BigInteger x, BigInteger m)
        {
            BigInteger r = x % m;
            return r < 0 ? r + m : r;
        }

        private static BigInteger ModInverse(BigInteger a, BigInteger m) => BigInteger.ModPow(Mod(a, m), m - 2, m);

        // Сложение двух точек кривой P1 + P2
        public static ECPoint PointAdd(ECPoint p1, ECPoint p2)
        {
            if (p1.IsInfinity) return p2;
            if (p2.IsInfinity) return p1;

            if (p1.X == p2.X)
            {
                if (Mod(p1.Y + p2.Y, P) == 0)
                    return ECPoint.Infinity;
                return PointDouble(p1);
            }

            BigInteger lambda = Mod((p2.Y - p1.Y) * ModInverse(p2.X - p1.X, P), P);
            BigInteger x3 = Mod(lambda * lambda - p1.X - p2.X, P);
            BigInteger y3 = Mod(lambda * (p1.X - x3) - p1.Y, P);
            return new ECPoint(x3, y3);
        }

        // Удвоение точки 2 * P1
        public static ECPoint PointDouble(ECPoint p1)
        {
            if (p1.IsInfinity || p1.Y == 0) return ECPoint.Infinity;

            BigInteger lambda = Mod((3 * p1.X * p1.X + A) * ModInverse(2 * p1.Y, P), P);
            BigInteger x3 = Mod(lambda * lambda - 2 * p1.X, P);
            BigInteger y3 = Mod(lambda * (p1.X - x3) - p1.Y, P);
            return new ECPoint(x3, y3);
        }

        // Вычитание точек P1 - P2 = P1 + (-P2)
        public static ECPoint PointSubtract(ECPoint p1, ECPoint p2)
        {
            if (p2.IsInfinity) return p1;
            return PointAdd(p1, new ECPoint(p2.X, Mod(-p2.Y, P)));
        }

        // Скалярное умножение k * P по лестнице Монтгомери (constant-time структура)
        public static ECPoint ScalarMultiply(BigInteger k, ECPoint point, List<string>? trace = null, string stageLabel = "")
        {
            k = Mod(k, N);
            ECPoint r0 = ECPoint.Infinity;
            ECPoint r1 = point;

            int bitLen = (int)k.GetBitLength();
            if (trace != null && !string.IsNullOrEmpty(stageLabel))
                trace.Add($"--- {stageLabel} (шагов: {bitLen}) ---");

            for (int i = bitLen - 1; i >= 0; i--)
            {
                bool bit = ((k >> i) & 1) == 1;
                if (!bit)
                {
                    r1 = PointAdd(r0, r1);
                    r0 = PointDouble(r0);
                }
                else
                {
                    r0 = PointAdd(r0, r1);
                    r1 = PointDouble(r1);
                }

                if (trace != null && !string.IsNullOrEmpty(stageLabel))
                {
                    trace.Add($"  Шаг {bitLen - i}/{bitLen} (бит k_{i}={(bit ? 1 : 0)}): " +
                              $"R0.X={r0.X:X} | R1.X={r1.X:X}");
                }
            }

            return r0;
        }

        // Кодирование блока текста в точку кривой методом Коблица
        public static ECPoint EncodeBytesToPoint(byte[] block)
        {
            // Добавляем ведущий маркер 0x01, чтобы не терять ведущие нулевые байты
            byte[] padded = new byte[block.Length + 1];
            padded[0] = 0x01;
            Array.Copy(block, 0, padded, 1, block.Length);

            BigInteger m = new BigInteger(padded, isUnsigned: true, isBigEndian: true);
            for (int j = 0; j < KoblitzShift; j++)
            {
                BigInteger x = m * KoblitzShift + j;
                BigInteger rhs = Mod(BigInteger.ModPow(x, 3, P) + A * x + B, P);
                BigInteger y = BigInteger.ModPow(rhs, (P + 1) / 4, P);
                if (Mod(y * y, P) == rhs)
                    return new ECPoint(x, y);
            }
            throw new CryptographicException("Не удалось закодировать блок сообщения в точку эллиптической кривой.");
        }

        // Декодирование точки кривой обратно в исходные байты блока
        public static byte[] DecodePointToBytes(ECPoint mPoint)
        {
            BigInteger m = mPoint.X / KoblitzShift;
            byte[] raw = m.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (raw.Length <= 1 || raw[0] != 0x01)
                throw new CryptographicException("Ошибка декодирования точки: неверный закрытый ключ или повреждённый шифротекст.");

            byte[] result = new byte[raw.Length - 1];
            Array.Copy(raw, 1, result, 0, result.Length);
            return result;
        }

        // Генерация случайного закрытого ключа d в диапазоне [1, N-1]
        public static BigInteger GeneratePrivateScalar()
        {
            byte[] bytes = RandomNumberGenerator.GetBytes(32);
            BigInteger d = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            return Mod(d, N - 1) + 1;
        }

        // Шифрование текста точками кривой (Эль-Гамаль на ECC)
        public static string EncryptText(string plainText, string receiverName, ECPoint receiverPublicKey, out List<string> trace)
        {
            trace = new List<string>
            {
                "=== НАЧАЛЬНЫЕ ДАННЫЕ И КОНСТАНТЫ КРИВОЙ (secp256k1) ===",
                $"Получатель: {receiverName}",
                $"Открытый ключ получателя Q.X: {receiverPublicKey.X:X}",
                $"Открытый ключ получателя Q.Y: {receiverPublicKey.Y:X}",
                $"Модуль поля P: {P:X}",
                $"Параметры уравнения: A = {A}, B = {B} (y^2 = x^3 + 7 mod P)",
                $"Порядок подгруппы N: {N:X}",
                $"Базовая точка G.X: {G.X:X}",
                $"Базовая точка G.Y: {G.Y:X}",
                "------------------------------------------------------------"
            };

            byte[] allBytes = Encoding.UTF8.GetBytes(plainText);
            var blocksOutput = new List<string>();

            for (int offset = 0; offset < allBytes.Length; offset += BlockSize)
            {
                int len = Math.Min(BlockSize, allBytes.Length - offset);
                byte[] chunk = new byte[len];
                Array.Copy(allBytes, offset, chunk, 0, len);

                int blockIndex = (offset / BlockSize) + 1;
                ECPoint M = EncodeBytesToPoint(chunk);
                BigInteger r = GeneratePrivateScalar();

                trace.Add($"=== БЛОК СООБЩЕНИЯ #{blockIndex} (длина: {len} байт) ===");
                trace.Add($"Точка сообщения M.X: {M.X:X}");
                trace.Add($"Точка сообщения M.Y: {M.Y:X}");
                trace.Add($"Эфемерный случайный ключ r: {r:X}");

                ECPoint C1 = ScalarMultiply(r, G, trace, $"Блок #{blockIndex}: C1 = r * G");
                ECPoint rQ = ScalarMultiply(r, receiverPublicKey, trace, $"Блок #{blockIndex}: r * Q");
                ECPoint C2 = PointAdd(M, rQ);

                trace.Add($"Итог блока #{blockIndex} -> C1 = ({C1.X:X}, {C1.Y:X})");
                trace.Add($"Итог блока #{blockIndex} -> C2 = M + r*Q = ({C2.X:X}, {C2.Y:X})");

                blocksOutput.Add($"{C1.X:X}:{C1.Y:X}:{C2.X:X}:{C2.Y:X}");
            }

            return string.Join(";", blocksOutput);
        }

        // Расшифрование текста из координат точек (C1, C2)
        public static string DecryptText(string cipherText, BigInteger receiverPrivateKey, out List<string> trace)
        {
            trace = new List<string>
            {
                "=== НАЧАЛЬНЫЕ ДАННЫЕ РАСШИФРОВАНИЯ (secp256k1) ===",
                $"Закрытый ключ получателя d: {receiverPrivateKey:X}",
                $"Модуль поля P: {P:X}",
                $"Параметры уравнения: A = {A}, B = {B}",
                "------------------------------------------------------------"
            };

            string[] blocks = cipherText.Trim().Split(';', StringSplitOptions.RemoveEmptyEntries);
            if (blocks.Length == 0)
                throw new FormatException("Пустой шифротекст.");

            var decryptedBytes = new List<byte>();

            for (int i = 0; i < blocks.Length; i++)
            {
                string[] coords = blocks[i].Split(':');
                if (coords.Length != 4)
                    throw new FormatException("Неверный формат шифротекста. Ожидаются координаты точек C1 и C2.");

                ECPoint C1 = new ECPoint(
                    BigInteger.Parse("00" + coords[0], NumberStyles.HexNumber),
                    BigInteger.Parse("00" + coords[1], NumberStyles.HexNumber));
                ECPoint C2 = new ECPoint(
                BigInteger.Parse("00" + coords[2], NumberStyles.HexNumber),
                BigInteger.Parse("00" + coords[3], NumberStyles.HexNumber));
                trace.Add($"=== РАСШИФРОВАНИЕ БЛОКА #{i + 1} ===");
                ECPoint S = ScalarMultiply(receiverPrivateKey, C1, trace, $"Блок #{i + 1}: S = d * C1");
                ECPoint M = PointSubtract(C2, S);
                trace.Add($"Восстановленная точка M = C2 - S = ({M.X:X}, {M.Y:X})");
                decryptedBytes.AddRange(DecodePointToBytes(M));
            }
            return Encoding.UTF8.GetString(decryptedBytes.ToArray());
        }
    }
}