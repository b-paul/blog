+++
title = "Parsing 3 digit numbers fast"
date = 2026-12-01
authors = ["bpaul"]

[extra]
latex = true
+++

today is the first of december, meaning it's the first day of eric wastl's infinite source of nerd snipes, colloquially known as advent of code!!
of course, i've already been nerd sniped by the first thing you need to do in the first problem of the year...

there was this super super cool post from a few years ago titled [the world's smallest hash table](https://orlp.net/blog/worlds-smallest-hash-table/) which showed an optimisation for another advent of code problem by creating this super cursed looking expression that just computed answers seemingly by magic.
the fun obversation made was that every line of input in the problem was exactly four bytes, and so each line could be treated instead as a u32 in little endian!
then some maths could be done to find a quick way to translate this u32 into the desired answer.

today's problem also has every line of input being four bytes, but here they are three digit numbers, so we are now tasked with trying to parse three digit numbers as quickly as we can, without caring at all about input validation!

we should first make a tester thingy
```rs
#[test]
fn test() {
    for n in 100..=999 {
        let arr = (n.to_string() + "\n").as_bytes().try_into().unwrap();
        let input = u32::from_le_bytes(arr);
        assert_eq!(n, parse(input));
    }
}
```

a number in little endian will have it's bytes something like `31 30 30 0a` or as a u32 `0x0a303031`.
a simple parser we can make in this format simply reads each byte of the u32, subtracts b'0', then multiplies the digits by their corresponding placements like so:
```rs
fn parse(input: u32) -> u32 {
    ((input & 0xff) - (b'0' as u32)) * 100
        + (((input >> 8) & 0xff) - (b'0' as u32)) * 10
        + (((input >> 16) & 0xff) - (b'0' as u32))
}
```
this works, but can we do better?!

## maths
okay let's do some maths.
call the hundreds digit $h$, tens digit $t$ and ones digit $o$.
then the input u32 to the parse function can be written
$$i = h + 256 t + 256^2 o + c$$
for some constant $c$ coming from ascii stuff (it's `0x0a303030`).
we want to translate $i$ into
$$n = 100h + 10t + o$$
somehow...
one idea (taken from the earlier mentioned small hash table post) is to try find numbers $a$ and $m$ such that $n = ai \pmod{m}$.
then we could calculate `n = (a * input) % m`!!

immediately we can see that since the coefficient of $h$ in $i$ is one, it must be that $a = 100$.
hence, we just need to solve for some modulus $m$ so that $25600 = 10 \pmod{m}$ and $256^2 \cdot 100 = 1 \pmod{m}$.
the second equation tells us that $100$ is the inverse of $256^2$, which implies that $10$ is the inverse of $256$.
we can then substitute this into the definition of modular congruence.
$$2560 - bm = 1$$
$$bm = 2559$$
so, m must be a factor of $2559$.
wow!!!
none of the proper factors of $2559$ are greater than $1000$, so this means $m = 2559$, else some three digit numbers will wrap around after taking their mod.

let's try use this formula in code and see what happens!
```rs
fn parse(input: u32) -> u32 {
    (100 * (input - 0x0a303030)) % 2559
}
```
and it passes all of the tests yayyy

## inspecting assembly
this is what the disassembly looks like
```asm
parse:
        imul    eax, edi, 100
        mov     ecx, 3437316539
        add     eax, 86846784
        imul    rcx, rax
        shr     rcx, 43
        imul    ecx, ecx, 2559
        sub     eax, ecx
        ret
```
delicious.
let's write this calculation in our rust code to make it look funnier!
```rs
fn parse(input: u32) -> u32 {
    let a = 100 * (input - 170930224) as u64;
    (a - ((3437316539 * a) >> 43) * 2559) as u32
}
```
ah yes, clickbait
