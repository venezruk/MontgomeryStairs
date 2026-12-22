using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace MontgomeryStairs
{
    public static class Curve25519Cipher
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger A24 = 121665;
        public static readonly byte[] BasePoint = CreateBasePoint();

        private static byte[] CreateBasePoint()
        {
            byte[] g = new byte[32];
            g[0] = 9;
            return g;
        }

        public static byte[] GeneratePrivateKey() => RandomNumberGenerator.GetBytes(32);
        public static byte[] GetPublicKey(byte[] privateKey) => X25519(privateKey, BasePoint);

        private static string ToHex(BigInteger val)
        {
            byte[] bytes = val.ToByteArray(isUnsigned: true, isBigEndian: true);
            return Convert.ToHexString(bytes);
        }

        private static BigInteger ClampScalar(byte[] kBytes)
        {
            byte[] k = (byte[])kBytes.Clone();
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            return new BigInteger(k, isUnsigned: true, isBigEndian: false);
        }

        private static BigInteger Mod(BigInteger x)
        {
            BigInteger r = x % P;
            return r < 0 ? r + P : r;
        }

        private static void CSwap(BigInteger swap, ref BigInteger x2, ref BigInteger x3)
        {
            BigInteger mask = BigInteger.Zero - swap;
            BigInteger dummy = mask & (x2 ^ x3);
            x2 ^= dummy;
            x3 ^= dummy;
        }

        // Добавлен необязательный параметр trace для записи всех шагов
        public static byte[] X25519(byte[] scalarBytes, byte[] uBytes, List<string>? trace = null, string stageTitle = "")
        {
            if (scalarBytes.Length != 32 || uBytes.Length != 32)
                throw new ArgumentException("Ключ и координата должны быть длиной 32 байта.");

            BigInteger k = ClampScalar(scalarBytes);

            byte[] uClamped = (byte[])uBytes.Clone();
            uClamped[31] &= 127;
            BigInteger u = new BigInteger(uClamped, isUnsigned: true, isBigEndian: false);

            BigInteger x1 = u;
            BigInteger x2 = 1, z2 = 0;
            BigInteger x3 = u, z3 = 1;
            BigInteger swap = 0;

            if (trace != null)
            {
                trace.Add($"<-- {stageTitle} -->");
                trace.Add($"[Ключ 1] Скаляр k (исходный, Hex): {Convert.ToHexString(scalarBytes)}");
                trace.Add($"[Ключ 1] Скаляр k (после clamping): {ToHex(k)}");
                trace.Add($"[Ключ 2] Координата точки u (Hex): {Convert.ToHexString(uBytes)}");
                trace.Add($"[Константа] Модуль поля P = 2^255 - 19: {ToHex(P)}");
                trace.Add($"[Константа] Коэффициент кривой A = 486662, a24 = {A24} (0x{A24:X})");
                trace.Add($"[Константа] Базовая точка G (u): 9");
                trace.Add($"[Инициализация] X2 = {x2}, Z2 = {z2}, X3 = {ToHex(x3)}, Z3 = {z3}");
                trace.Add("<-------------------------------------------------->");
            }

            for (int t = 254; t >= 0; t--)
            {
                BigInteger kt = (k >> t) & 1;
                swap ^= kt;
                CSwap(swap, ref x2, ref x3);
                CSwap(swap, ref z2, ref z3);
                swap = kt;

                BigInteger a = Mod(x2 + z2);
                BigInteger aa = Mod(a * a);
                BigInteger b = Mod(x2 - z2);
                BigInteger bb = Mod(b * b);
                BigInteger e = Mod(aa - bb);
                BigInteger c = Mod(x3 + z3);
                BigInteger d = Mod(x3 - z3);
                BigInteger da = Mod(d * a);
                BigInteger cb = Mod(c * b);

                x3 = Mod((da + cb) * (da + cb));
                BigInteger diff = Mod(da - cb);
                z3 = Mod(x1 * Mod(diff * diff));
                x2 = Mod(aa * bb);
                z2 = Mod(e * Mod(aa + A24 * e));

                if (trace != null)
                {
                    trace.Add(
                        $"Шаг {255 - t}/255 (бит t={t}, k_t={kt}):\n" +
                        $"  A  = {ToHex(a)}\n" +
                        $"  AA = {ToHex(aa)}\n" +
                        $"  B  = {ToHex(b)}\n" +
                        $"  BB = {ToHex(bb)}\n" +
                        $"  E  = {ToHex(e)}\n" +
                        $"  C  = {ToHex(c)}\n" +
                        $"  D  = {ToHex(d)}\n" +
                        $"  DA = {ToHex(da)}\n" +
                        $"  CB = {ToHex(cb)}\n" +
                        $"  X2' = {ToHex(x2)}\n" +
                        $"  Z2' = {ToHex(z2)}\n" +
                        $"  X3' = {ToHex(x3)}\n" +
                        $"  Z3' = {ToHex(z3)}"
                    );
                }
            }

            CSwap(swap, ref x2, ref x3);
            CSwap(swap, ref z2, ref z3);

            BigInteger zInv = BigInteger.ModPow(z2, P - 2, P);
            BigInteger res = Mod(x2 * zInv);

            byte[] outBytes = res.ToByteArray(isUnsigned: true, isBigEndian: false);
            byte[] result = new byte[32];
            Array.Copy(outBytes, result, Math.Min(outBytes.Length, 32));

            if (trace != null)
            {
                trace.Add("<-------------------------------------------------->");
                trace.Add($"[Финализация] Инверсия Z2^(P-2) mod P: {ToHex(zInv)}");
                trace.Add($"[Результат X25519] X2 * Z2^(-1) mod P (Hex): {Convert.ToHexString(result)}");
            }

            return result;
        }

        public static string EncryptText(string plainText, byte[] receiverPublicKey, out List<string> steps)
        {
            steps = new List<string>();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);

            byte[] ephemeralPriv = GeneratePrivateKey();
            byte[] ephemeralPub = X25519(ephemeralPriv, BasePoint, steps, "Этап 1: Вычисление эфемерного открытого ключа R = k_eph * G");
            byte[] sharedSecret = X25519(ephemeralPriv, receiverPublicKey, steps, "Этап 2: Вычисление общего секрета S = k_eph * Q_pub");

            byte[] symmetricKey = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                ikm: sharedSecret,
                outputLength: 32,
                salt: ephemeralPub,
                info: Encoding.UTF8.GetBytes("Curve25519-ECIES"));

            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] ciphertext = new byte[plainBytes.Length];
            byte[] tag = new byte[16];

            using (var aes = new AesGcm(symmetricKey, tagSizeInBytes: 16))
            {
                aes.Encrypt(nonce, plainBytes, ciphertext, tag, associatedData: ephemeralPub);
            }

            steps.Add("<-- Этап 3: Симметричное AEAD-шифрование (HKDF-SHA256 + AES-256-GCM) -->");
            steps.Add($"Ключ шифрования (HKDF): {Convert.ToHexString(symmetricKey)}");
            steps.Add($"Синхропосылка N (Nonce): {Convert.ToHexString(nonce)}");
            steps.Add($"Имитовставка (Tag): {Convert.ToHexString(tag)}");
            steps.Add($"Шифротекст (Hex): {Convert.ToHexString(ciphertext)}");

            byte[] packet = new byte[32 + 12 + 16 + ciphertext.Length];
            Buffer.BlockCopy(ephemeralPub, 0, packet, 0, 32);
            Buffer.BlockCopy(nonce, 0, packet, 32, 12);
            Buffer.BlockCopy(tag, 0, packet, 44, 16);
            Buffer.BlockCopy(ciphertext, 0, packet, 60, ciphertext.Length);

            return Convert.ToBase64String(packet);
        }

        public static string DecryptText(string base64Packet, byte[] receiverPrivateKey, out List<string> steps)
        {
            steps = new List<string>();
            byte[] packet = Convert.FromBase64String(base64Packet.Trim());
            if (packet.Length < 60)
                throw new CryptographicException("Некорректная длина криптограммы.");

            byte[] ephemeralPub = new byte[32];
            byte[] nonce = new byte[12];
            byte[] tag = new byte[16];
            byte[] ciphertext = new byte[packet.Length - 60];

            Buffer.BlockCopy(packet, 0, ephemeralPub, 0, 32);
            Buffer.BlockCopy(packet, 32, nonce, 0, 12);
            Buffer.BlockCopy(packet, 44, tag, 0, 16);
            Buffer.BlockCopy(packet, 60, ciphertext, 0, ciphertext.Length);

            byte[] sharedSecret = X25519(receiverPrivateKey, ephemeralPub, steps, "Этап 1: Восстановление общего секрета S = d_priv * R_pub");

            byte[] symmetricKey = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                ikm: sharedSecret,
                outputLength: 32,
                salt: ephemeralPub,
                info: Encoding.UTF8.GetBytes("Curve25519-ECIES"));

            byte[] plainBytes = new byte[ciphertext.Length];
            using (var aes = new AesGcm(symmetricKey, tagSizeInBytes: 16))
            {
                aes.Decrypt(nonce, ciphertext, tag, plainBytes, associatedData: ephemeralPub);
            }

            steps.Add("<-- Этап 2: Проверка имитовставки и расшифрование AES-256-GCM -->");
            steps.Add($"Ключ расшифрования (HKDF): {Convert.ToHexString(symmetricKey)}");
            steps.Add($"Синхропосылка N (Nonce): {Convert.ToHexString(nonce)}");
            steps.Add($"Проверка имитовставки (Tag): успешно ({Convert.ToHexString(tag)})");

            return Encoding.UTF8.GetString(plainBytes);
        }
    }
}
