<?php
namespace AIWAF\Core;

/** rand 0.8 StdRng's seeded ChaCha12 stream and u32 shuffle sampling. */
final class RustStdRng
{
    private const MASK = 0xffffffff;
    private array $key = [];
    private int $counter = 0;
    private array $buffer = [];
    private int $position = 0;

    public function __construct(int $seed)
    {
        // rand_core 0.6 SeedableRng::seed_from_u64 expands the seed with PCG32.
        $low = $seed & self::MASK;
        $high = ($seed >> 32) & self::MASK;
        for ($i = 0; $i < 8; $i++) {
            [$productLow, $productHigh] = self::multiply32($low, 0x4c957f2d);
            [$cross1] = self::multiply32($low, 0x5851f42d);
            [$cross2] = self::multiply32($high, 0x4c957f2d);
            $nextLow = $productLow + 0x6fbe17f3;
            $high = ($productHigh + $cross1 + $cross2 + 0xa17654e4 + ($nextLow >> 32)) & self::MASK;
            $low = $nextLow & self::MASK;
            $shiftedLow = (($low >> 18) | (($high & 0x3ffff) << 14)) & self::MASK;
            $shiftedHigh = $high >> 18;
            $xorLow = $shiftedLow ^ $low;
            $xorHigh = $shiftedHigh ^ $high;
            $xorshifted = (($xorLow >> 27) | (($xorHigh & 0x7ffffff) << 5)) & self::MASK;
            $rot = $high >> 27;
            $this->key[] = (($xorshifted >> $rot) | ($xorshifted << ((32 - $rot) & 31))) & self::MASK;
        }
    }

    private static function multiply32(int $a, int $b): array
    {
        $a0 = $a & 0xffff;
        $a1 = $a >> 16;
        $b0 = $b & 0xffff;
        $b1 = $b >> 16;
        $middle = $a0 * $b1 + $a1 * $b0;
        $low = $a0 * $b0 + (($middle & 0xffff) << 16);
        return [$low & self::MASK, ($a1 * $b1 + ($middle >> 16) + ($low >> 32)) & self::MASK];
    }

    private static function rotate(int $value, int $bits): int
    {
        return (($value << $bits) | ($value >> (32 - $bits))) & self::MASK;
    }

    private static function quarter(array &$x, int $a, int $b, int $c, int $d): void
    {
        $x[$a] = ($x[$a] + $x[$b]) & self::MASK;
        $x[$d] = self::rotate($x[$d] ^ $x[$a], 16);
        $x[$c] = ($x[$c] + $x[$d]) & self::MASK;
        $x[$b] = self::rotate($x[$b] ^ $x[$c], 12);
        $x[$a] = ($x[$a] + $x[$b]) & self::MASK;
        $x[$d] = self::rotate($x[$d] ^ $x[$a], 8);
        $x[$c] = ($x[$c] + $x[$d]) & self::MASK;
        $x[$b] = self::rotate($x[$b] ^ $x[$c], 7);
    }

    private function refill(): void
    {
        $initial = array_merge([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574],
            $this->key, [$this->counter & self::MASK, ($this->counter >> 32) & self::MASK, 0, 0]);
        $x = $initial;
        for ($round = 0; $round < 6; $round++) {
            self::quarter($x, 0, 4, 8, 12);
            self::quarter($x, 1, 5, 9, 13);
            self::quarter($x, 2, 6, 10, 14);
            self::quarter($x, 3, 7, 11, 15);
            self::quarter($x, 0, 5, 10, 15);
            self::quarter($x, 1, 6, 11, 12);
            self::quarter($x, 2, 7, 8, 13);
            self::quarter($x, 3, 4, 9, 14);
        }
        $this->buffer = [];
        for ($i = 0; $i < 16; $i++) $this->buffer[] = ($x[$i] + $initial[$i]) & self::MASK;
        $this->position = 0;
        $this->counter++;
    }

    public function next32(): int
    {
        if ($this->position >= count($this->buffer)) $this->refill();
        return $this->buffer[$this->position++];
    }

    /** rand 0.8 Standard f64 uses the high 53 bits of next_u64. */
    public function nextFloat(): float
    {
        $low = $this->next32();
        $high = $this->next32();
        return (($high * 2097152) + ($low >> 11)) / 9007199254740992.0;
    }

    /** rand 0.8 UniformInt<u32>::sample_single uses multiply-high with a conservative rejection zone. */
    public function index(int $exclusive): int
    {
        if ($exclusive < 1 || $exclusive > 0x7fffffff) throw new \InvalidArgumentException('Invalid random bound');
        $bits = strlen(decbin($exclusive));
        $zone = ($exclusive << (32 - $bits)) - 1;
        do {
            $product = $this->next32() * $exclusive;
        } while (($product & self::MASK) > $zone);
        return $product >> 32;
    }

    /** Rust's bootstrap row sampling uses usize, hence u64 on 64-bit hosts. */
    public function index64(int $exclusive): int
    {
        if ($exclusive < 1 || $exclusive > 0x7fffffff) throw new \InvalidArgumentException('Invalid random bound');
        $bits = strlen(decbin($exclusive));
        $zoneHigh = ($exclusive << (32 - $bits)) - 1;
        do {
            $lowProduct = $this->next32() * $exclusive;
            $highProduct = $this->next32() * $exclusive + ($lowProduct >> 32);
            $lowHigh = $highProduct & self::MASK;
        } while ($lowHigh > $zoneHigh);
        return $highProduct >> 32;
    }

    public function shuffle(array $values): array
    {
        $values = array_values($values);
        for ($i = count($values) - 1; $i > 0; $i--) {
            $other = $this->index($i + 1);
            [$values[$i], $values[$other]] = [$values[$other], $values[$i]];
        }
        return $values;
    }
}
