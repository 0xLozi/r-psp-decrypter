# PSARDecrypter.cpp
## is_5_d_num()
Code:
```cpp
static int is5Dnum(char *str)
{
    int len = strlen(str);

    if (len != 5)
        return 0;

    int i;

    for (i = 0; i < len; i++)
    {
        if (str[i] < '0' || str[i] > '9')
            return 0;
    }

    return 1;
}
```
#### Hypothesis
Seeing this function, I think it tells me something: I suppose is5Dnum means "is 5 digits the length of the string that Im sending as a parameter?"
If I suppose that function means that, then everything makes sense. Since `int len` stores the length of the string that I'm sending as a parameter (well... the array of chars, but technically a string is an array of bytes IN C, In rust we have to be really carefull while doing the translation since it's different).
Then we check if len is not equal to 5 -> if true, then we return 0

Then we do an iteration for each character from the array and we check 2 things:
- if `str[i]` is less than 0 (I think this means is a null byte?)
- if `str[i]` is greater than 9 (I think this means that also is null? I don't know...)

#### Solution
While doing a deep research about this, I stumble upon something interesting about chars in c: **characters in C are really just small integers**.
so for example, in ASCII:
- `'0' -> 48`
- `'9' -> 57`
- `'A' -> 65`

**So when I write:**
`str[i] < '0'` -> The compiler actually compares integer values:
`str[i] < 48`
and `str[i] > '9'` -> becomes -> `str[i] > 57`

**If the value is**
Less than `48` → not a digit
Greater than `57` → not a digit



## Lines 519-544 switch statement before is_5_d_num()
Code:
```cpp
if (is5Dnum(name))
{
    if (atoi(name) >= 100 || (atoi(name) >= 10 && intVersion < 660))
    {
        int found = 0;
        for (const auto &table : g_tables) {
            if (table.size() > 0) {
                found = FindTablePath(table.data(), table.size(), name, name);
                if (found) {
                    break;
                }
            }
        }

        if (!found)
        {
            printf("Part 1 Error: cannot find path of %s.\n", name);
            continue;
        }
    }
}
```
### Hypothesis
Ok first, inside we have a switch statmente which'll depend on if it's true or false. Then whe enter into another switch statement which is **larger** than the other one:
`if (atoi(name) >= 100 || (atoi(name) >= 10 && intVersion < 660))`
This tells us lots of things:
- If `atoi(name) >= 100` (I don't know that that means yet)
- if `atoi(name) >= 100` (I don't know)
- AND `intVersion < 660` (This one I know it since I had to parse the slice in order to get the desired int version thing)

Now that we know what we lack, let's investigate about atoi() thing, which I dont know:
Is it inside the file or is it a custom function? -> NO
Is it a dependency? -> Probably YES
By doing a short research, I found the meaning of `atoi()`:

Term:
- `atoi()` in C++ stands for "ASCII to integer" and converts a numeric string into an integer value, stopping at the first non-digit character.
That's nice, so technically what it does is convert a numeric string (which makes sense since a char is technically a number but in ascii) Into an integer value, and it stops at the non-digit character (which might be null byte, since we only have digits inside the name)

### Solution
First -> `cargo add atoi`

### Second Hypothesis
I see something that is really weird here:
```cpp
int found = 0;
for (const auto &table : g_tables) {
    if (table.size() > 0) {
        found = FindTablePath(table.data(), table.size(), name, name);
        if (found) {
            break;
        }
    }
}

if (!found)
{
    printf("Part 1 Error: cannot find path of %s.\n", name);
    continue;
}
```
**Questions:**
1. What the hell is g_tables?
2. What is FindTablePath
3. Where does g_table comes from?

Then, let's research about g_tables inside the original code:
```cpp
// File tables, com = offset 0, then 01g = offset 1, etc.
std::array<std::vector<char>, 13> g_tables;
```
This is the first appearance inside `PsarDecrypter.cpp`!!!
So this is an array of arrays of character which it's size is 13? mmm this is kinda confusing.
Because it is declared as a global variable at the top of the file, it isn't initialized with any secret data whatsoever. So when the program starts, it's literally just 13 empty arrays (size 0)...

And below that, we have this:
```cpp
const std::vector<std::pair<std::string, int>> g_tableFilenames = {
    {"com:00000", 0},
    {"01g:00000", 1},
    {"02g:00000", 2},
    {"00001", 1},
    {"00002", 2},
    {"00003", 3},
    {"00004", 4},
    {"00005", 5},
    {"00006", 6},
    {"00007", 7},
    {"00008", 8},
    {"00009", 9},
    {"00011", 11},
    {"00012", 12}
};
```
What a coincidence, it's size is 13...
The second appearance inside the code is the iterator that we already saw:
```cpp
    for (const auto &table : g_tables) {
        if (table.size() > 0) {
            found = FindTablePath(table.data(), table.size(), name, name);
            if (found) {
                break;
            }
        }
    }
```
So... Where the hell does `g_tables` get filled?
It seems that it gets filled dynamically while the main extraction loop is running...
There's something that I'm missing: a go-between function, so this is the loop process:
1. Extract -> Calls `pspPSARGetNextFile` and gets the decrypted, unzipped data and it's name
3. The "go-between" function: what's the name on the g_tableFilenames's list? THAT'S WHERE I HAVE TO FIND OUT WHERE IT DOES THAT.
#### While reading the entire code, I found the solution:
The entire PSAR extraction process relies on a desing choice by Sony: the physical order of the files inside the archive is important!!!. But why?
Sony stacked the archive sequentially like if it was the pages of a book: The damm "Table of Contents" are places at the very beginning of the archive, and the "Chapters" are placed later. This ensures the program dynamically builds its routing system BEFORE it actually really need to use the Table itself!!!!.

`while(1) timeline`
The main loop extracts chunks one by one from the archive. So depending on what type of file comes down the pipeline, the loop processes like this:
1. Building the Map (Table of Contents)
- When the loop extracts early chunks, it encounters names like com:000 or 0001.
- These are MAP FILES. They bypass the first is_5_d_num() that I translated before because they contain letters or fail the firmware version conditions!!!.
- So the code reaches an else block where it checks the name against g_table_filenames list!!!
- And then it finds a match, it decrypts the map file and directly copies the unzipped bytes into the corresponding g_tables array in RAM
So the go-between function needed was already the one that's inside the `else {}` thing...

So know the translation is so much easy since yesterday
```cpp
int found = 0;
for (const auto &table : g_tables) {
    if (table.size() > 0) {
        found = FindTablePath(table.data(), table.size(), name, name);
        if (found) {
            break;
        }
    }
}
```
So since first it checks if the table.len() is higher than 0, then it first checks wheter is empty or no, so we don't have to be skeptical that it'll send into FindTablePath an empty `Vec<u8>`.

**Translation:**
```rust
for table in &mut *g_tables {
    if table.len() > 0 {
        let found = find_table_path(table.data(), table.len(), name, name);
        if found {
            break;
        }
    }
}
```
But I don't understand the last 2 parameters that I'm sending: Why do we send the same variable? Let's reverse_engineer the function itself:

## FindTablePath function Reverse Engineering
Ok... This function is somewhat big:
```cpp
static int FindTablePath(const char *table, int table_size, char *number, char *szOut)
{
    int i, j, k;

    for (i = 0; i < table_size-5; i++)
    {
        if (strncmp(number, table+i, 5) == 0)
        {
            for (j = 0, k = 0; ; j++, k++)
            {
                if (table[i+j+6] < 0x20)
                {
                    szOut[k] = 0;
                    break;
                }

                if (table[i+5] == '|' && !strncmp(table+i+6, "flash", 5) &&
                    j == 6)
                {
                    szOut[6] = ':';
                    szOut[7] = '/';
                    k++;
                }
                else if (table[i+5] == '|' && !strncmp(table+i+6, "ipl", 3) &&
                    j == 3)
                {
                    szOut[3] = ':';
                    szOut[4] = '/';
                    k++;
                }
                else
                {
                    szOut[k] = table[i+j+6];
                }
            }

            return 1;
        }
    }

    return 0;
}
```
Let's analyze first their parameters:
`static int FindTablePath(const char *table, int table_size, char *number, char *szOut)`
What I see here is that we are sending:
- A const char pointer called "table"
- An integer which might be the table_size of the table above
- A pointer of chars called number

- A pointer of chars called szOut (Which I think it's the abbreviation of sizeOut, but of what? And why it creates 2 references at the same memory address? This is highly dangerous and It'll make me fight with the rust compiler non-stop...)
- NO, GOT THIS ABOVE WRONG: Since this is actually ancient C++ naming convention called Hungarian Notation:
    - sz stands for String-Zero-Terminated I think (which is a standard C-String endingin a null byte `\0`)
    - Out means it's a buffer intended to be written to and returned to the caller.

Then inside the function what it does is iterate between each collum (because it's a matrix); First they do the first iterator (int i = 0) up to the desired lenght that the Vec inside has.But i think it doesn't make any sense, because the first array is a fixed-size, but the other one isn't, so why sending the table size?...
Something is weird, because the iterator goes from 0 up to the table size -5.. What?
I Think what the programmer did was do the in-place overwrite, which is highly efficient for the 32mb ram of the psp but highly risky...

1. The function reads for example "00010" from the number pointer
2. Then it finds the real path (e.g., "bsjh/modulue_urmom.prx).
3. Then immediately writes the new path directly over the "00010" string in the exact same memory array by using the szOut pointer.

### Just to clarify
table is not matrix, is a giant 1D array OF BYTES. It's literally just raw text contents of the map file dumped into the memory. So my bad there...
The problem is that, when I open that map file in NOTEDPAD, the raw text inside "table" is something like this:
```txt
00010|flash0/kd/loadexec.prx[0x0A]00011|vsh/module/vshmain.prx[0x0A]
```

I'm just gonna trust the original code for now, and once I finished with it, I might debugg it and see if their hyptothesis are true. Because now I don't have a hacked PSP at my disposal in order to make the dump into ram thing..


### Analysing FindTablePath
1. Declares i, j, k as int

2. First for-loop | Ranges -> i = 0; i M table_size-5; i++
Why this: While doing the research, found something interesting:
    - It's a safe mechanism in order to prevent buffer overflow
Why is that? Let's look below:

`if (strncmp(number, table+i, 5) == 0)`

The function `strncmp` what it does is that it takes like a "magnifying glass" of 5 bytes wide, then it places at index `i`, and reads 5 characters to see if they match out 5 digit number (like for example `00010`).

Now let's make this hypothesis: imagine the table is 100 bytes long, right?
The loop goes into that 5 bytes magnifying glass through the array one step at a time: `i = 0`, `i = 1`, `i = 2`...

Then what happens when the loop reaches **i = 98**?
- The **magnifying glass** will try to read 5 bytes starting from 98... it'll fall of the edge of the array -> Segmentation fault!!!

By writing `i < table_size - 5` the programmer is making sure the **Segmentation Fault** behavior doesn't happen.
Why writing in Rust `for  i in 0..table.len()` it perfectly mimics the C++ behavior. But we must be carefull, since if `table.len()` happens to be less than 5, it will cause an integer underflow, resulting into panic with Rust's side.

# pspDecryptTable
It's not inside PsarDecrypter.cpp, so by looking at the imports, I might guess is inside pspdecrypt_lib.cpp or smt like that...

```cpp
int pspDecryptTable(u8 *buf1, u8 *buf2, int size, int psarVersion, int mode)
```
gotcha!!!. but it's not a big function btw. But just in case I'm going to create a new file .rs
The translation was really easy, but I stumble upon another medium wall

# DecryptT 
DES_key_schedule schedule;
What does that even mean? 💀 Maybe a struct inside the file? mhhm, a timer?
I think is being imported with another library, since it's not a custom struct.. Let's research about it
`des_key_sched(3)` - Linux man page
`#include <openssl/des.h>` gotcha!!!, It's the fourth import inside pspdecrypt_lib.cpp
Let's dissect and understand what does this even mean:
- "This library contains a fast implementation of the DES encryption algorithm."
- "DES encryption" algorithm? What is that? Let's get deeper

DES encryption uses the same key for both encryption and decryption. And it uses 56 bits of lenght for the key, which means It's insecure for modern applications because it's too short.
It's an algorithm that takes a fixed-length string of plaintext and uses complicated operations in order to convert it into another ciphertext bitstring of the same length. In the case of DES -> size is 64 bits. DES also uses a key to customize the transformation.

Now that we know that, we can understand what does DES_key_schedule means inside linux man page:
It's just a data structure that internaly contains the precomputed round keys.
DES key (8 bytes) -> DES_set_key(..) -> DES_key_schedule() -> DES_ecb_encrypt(...) bla bla bla
DES_set_key_unchecked: Takes the original 8 bytes key and fills in the `DES_key_schedule`-> The "unchecked" version doesn't verify whether the key has correct parity bits or whether it's a known weak key or smt like that.
https://upload.wikimedia.org/wikipedia/commons/thumb/6/6a/DES-main-network.png/500px-DES-main-network.png

`DES_ncbc_encrypt()`: Encrypts (or decrypts) data using:
- DES key schedule
- Initialization vector (IV)
- CBC mode of OPERATION

Ok I had to view the documentation about how DES works. Here's a summary:
DES_key_schedule is the first generation of a des_key based on a 8 byte key. And this type makes sure to fullfill the needs of the DES_cblock type.
- To generate a DES key schedule, the library needs an input “DES key” in the standard DES format: 8 bytes (DES_cblock).
- Those 8 bytes include one odd-parity bit per byte (commonly the LSB).
- The library then uses those bytes to derive the internal key schedule (effectively based on the 56 key bits, with parity bits serving formatting/validation roles).

So I grab an implementation of this DES encryption algorithm and put it into my own project.
Thanks I3r1h0n for the implementation. Here's the original DES implementation repo: https://github.com/I3r1h0n/des-rs/tree/main

So... When I use `DES_cbc_encrypt(buf, buf, size, &schedule, (DES_cblock*)&table_keys[mode].iv, DES_DECRYPT);` and I pass `DES_DECRYPT`, what it does inside the original C++ library is apply the key backwards, therefore I had to `reverse()` it by doing this:

```rust
schedule.reverse();
```
Since it doesn't have a DES_DECRYPT flag to do the work for me, I had to make this sightgly change in order to make this work.

Sorry but this implementation of des is simple... I need something really specific which is cbc_encrypt, and all of this stuff can be automated by just adding the official crate from Rust...

`cargo add des`

DES_set_key_unchecked means it does not validate the parity bits or reject weak keys. It simply takes the 8 bytes as provided and computes the key schedule.

### Let's make a summary of what I've found throughout this 3 days
`des::Des` -> This is the engine, like the raw mathematical **Data Encryption Standard (DES)** algorithm.
- To make a short summary -> It takes exactly `8 bytes` of raw data, scrambles or unscrambles them using a key and then outputs 8 bytes.
- We need it because the `C/C++` tool uses `DES_set_key_unchecked` and `DES_cbc_encrypt`.
The `des::Des` struct replaces the `low-level` math. However, because it only processes `8 bytes` at a time, it can't decrypt the entire buf array on it's own.

`cbc::Decryptor` -> This stand for Cipher Block Chaining (CBC), it's an universal manager for block ciphers.
- This is necessary because `des::Des` is limited to **8 bytes**, so we need a manager in order to cut the massive array into **8-byte CHUNKS**, and then feed them into the DES algorithm one by on, and then link them together using the initial vector (IV).


### WriteFile
While doing a research by looking at the imports, I stumble across a file called "common.h". Entered into that file and found WriteFile. So I was right: It was a custom function, not a native one. 
I have gound the .cpp file that implements this "WriteFile":
```cpp
#include <fstream>
#include <zlib.h>

#include "CommonTypes.h"

int WriteFile(const char *file, void *buf, int size)
{
    std::fstream myfile;
    myfile = std::fstream(file, std::ios::out | std::ios::binary);
    myfile.write((char*)buf, size);
    myfile.close();
    return size;
}
```
There is more code that I'm not putting since it's not the main topic (e.g. gunzip, that's why It imported `zlib.h`).

So `WriteFile` returns an int and receives a const char pointer called file, a void pointer called buf, and a size.
Then it performs `fstream`, `write`, and `close`.

#### Why I decided write_all() as a replacement for write() in C
If I have a custom buffer that is 500 bytes len, while doing the write() function in C, the OS is the one that manages that writing, so If the CPU is busy and can only write 200 bytes from 500 bytes needed, it just writes those 200 bytes and then returns the result, leading to undefined behavior and uncompleted writes.

Therefore What rust does with write_all() is, just as the function describes, make sure that the OS writes each byte from the buffer and until it doesn't finished writing every byte, it doesn't stop.

---

# I got stuck at decryption type 5. Here's where I got stuck

```rust
fn psp_decrypt_type6(inbuff: &mut [u8], outbuf: &mut Option<&mut [u8]>, external_seed: &[u8;16]) -> Result<usize, PspError> {
    ...
    // here we check that range is non-zero.. Well, it's disabled... But it says that I have to
    // check above about why... But it doesn't say anything... Liek wtf
    let xorbuff = expanded_seed (
        pti.key, 
        pti.code as i32,
        Some(external_seed), // Here we inyect the key that we stole from PSAR
    )?;
    
    Ok(9853)
}
```

So basically, when I look at pti.key, it isn't just like type5:
```rust
// Here we use the external seed instead of tag.seed
let xorbuff = expanded_seed(
    tag.key, 
    tag.code as i32,
    Some(external_seed), // Here we inyect the key that we stole from PSAR
)?;
```
Here, it takes `tag.key` as a `&'static TAG_INFO2`, and `&'static TAG_INFO2` is `pub key: &'static [u8; 16]`. So when I use `expanded_seed`, `expanded_seed` receives `key: i32`... Wait, I lied, `tag.key` is being sent as a seed rather than a key whatsoever. Therefore it's type is valid for it. Ok I'm gonna look up into the original implementation and see how they send tag.key:

#### Original Implementation:
```c
// expand the seed into a xor buffer
auto xorbuf = expandSeed(pti->key, pti->code, seed);
```
And in order to recall what were the parameters of expandSeed inside the original implementation, this is how it is:

```c
static std::array<u8, 0x90> expandSeed(const u8 *seed, int key, const u8 *bonusSeed = nullptr)
```

Interesting, so basically the key is doing the same: rather than being sent as a key, is being sent as a `u8 *seed`... I don't know what they do that, but is so fcking confusing.

Ok so in order to implement this by myself, I have to understand what exactly is the pti type. Becase when I perform get_tag_info2, key could be a u8 key or a u32 key:
```rust
#[allow(non_camel_case_types)]
pub struct TAG_INFO {
    pub tag: u32,
    pub key: KeyType,
    pub code: u8,
    pub code_extra: u8,
}

// and
pub enum KeyType {
    U32(&'static [u32; 36]),
    U8(&'static [u8; 144]),
}
```

So that's where my brain collapses. this is what it returns get_tag_info2 inside the original tool:
```c
static const TAG_INFO2 *GetTagInfo2(u32 tagFind)
{
	for (u32 iTag = 0; iTag < sizeof(g_tagInfo2) / sizeof(TAG_INFO2); iTag++)
	{
		if (g_tagInfo2[iTag].tag == tagFind)
		{
			return &g_tagInfo2[iTag];
		}
	} 

	return NULL; // not found
}
```
It returns a NULL (lol) or a reference pointing to the iTag index, and if we look at what exactly is the type, we find this:
```c
struct TAG_INFO2
{
	u32 tag; // 4 byte value at offset 0xD0 in the PRX file
	const u8 *key; // 16 bytes keys
	u8 code; // code for scramble
	u8 type;
	const u8 *seed;
};

```

wow, it's 16 bytes keys, so why did it create a KeyType struct? because from what I see inside the original tool, there aren't any 32 bytes long key...Ok my bad, I was looking at `TAG_INFO2` rather than `TAG_INFO` lmao. Ok let's do this again:
```c
struct TAG_INFO
{
	u32 tag; // 4 byte value at offset 0xD0 in the PRX file
	const u32 *key; // "step1_result" use for XOR step
	u8 code;
	u8 codeExtra;
};
```

Yes!!! the key is a u32 pointer. And here:
```c
	const auto pti = GetTagInfo2((u32)*(u32_le *)&inbuf[0xD0]);

```
### Solution
Sleep more...While looking at the original code, I haven't noticed that typ6 was calling `get_tag_info2` rather than `get_tag_info`. that's why I was trying to understand how the hell can I convert a u32 into a u16 and aso trying to understand why exactly they made that decision. But the error was mine though. It was that I was using another function rather than using get_tag_info normally... Well at least now it works so perfect.



### Continuation
I got really stuck at this point to be specific:
```c
	constexpr auto offset = sizeof(PSP_Header)-sizeof(KIRK_CMD1_ECDSA_HEADER)-sizeof(type6.prxHeader);
	KIRK_CMD1_ECDSA_HEADER *header = reinterpret_cast<KIRK_CMD1_ECDSA_HEADER *>(outbuf+offset);

	if (outbuf != inbuf)
	{
		memcpy(outbuf, inbuf, size);
	}

	memset(header, 0, sizeof(KIRK_CMD1_ECDSA_HEADER));
	memcpy(outbuf+offset+0x40, type6.ecdsaSignatureTail, sizeof(type6.ecdsaSignatureTail));
	memcpy(reinterpret_cast<u8*>(&header->data_size), type6.kirkMetadata, sizeof(type6.kirkMetadata));
	memcpy(reinterpret_cast<u8*>(header)+sizeof(KIRK_CMD1_ECDSA_HEADER), type6.prxHeader, sizeof(type6.prxHeader));
	decryptKirkHeader(reinterpret_cast<u8*>(header), type6.kirkHeader, xorbuf.cbegin()+0x10, pti->code);
	header->mode = 1;
	header->ecdsa_hash = 1;

	if (sceUtilsBufferCopyWithRange(outbuf, size, reinterpret_cast<u8*>(header), size - offset, KIRK_CMD_DECRYPT_PRIVATE) != 0)
	{
		return -4;
	}

	return decryptSize;
```
Let me explain: What it does inside line 1 is to perform a reinterpretation_cast, which basically create a pointer of type KIRK_CMD1_ECDSA_HEADER and points it into a certain range of the outbuff. To be specific at outbuf index + offset. So it might be outbuff + 0x90, because offset is 0x40 (from what I've calculated). So the reinterpretation starts from `[0x40..]` up to the final.

`offset = 0x150 - 0x90 - 0x80 = 0x40`, so `header` is `outbuf + 0x40` reinterpreted as a `KIRK_CMD1_ECDSA_HEADER*`. It is a typed view over `0x40..0xD0` (0x90 bytes). Nothing is copied or parsed at that line.



```c
	decryptKirkHeader(reinterpret_cast<u8*>(header), type6.kirkHeader, xorbuf.cbegin()+0x10, pti->code);
```
I'm trying to understand this:
`auto xorbuf = expandSeed(pti->key, pti->code);`

`xorbuff` is the result of expandSeed, basically what it returns expandSeed is this:
`std::array<u8, 0x90>`

So xorbuff is an array of u8 of size `0x90`

Now what I know about cbegin() is that calling that functions converts that xorbuff into an iterator, and with that I can advance 0x10 positions of that iterator, but then it still is an iterator at that point. And the functions expects that it receives this:

`static void decryptKirkHeader(u8 *outbuf, const u8 *inbuf, It xorbuf, int key)`

Oh wait, it receives an Iterator, OOOOOH wait, I didn't know it, what exactly is this?:
```c
template<typename It>
static void decryptKirkHeader(u8 *outbuf, const u8 *inbuf, It xorbuf, int key)
the template above?
template<typename It>
static void decryptKirkHeader(u8 *outbuf, const u8 *inbuf, It xorbuf, int key)
{
	for (auto i = 0; i < 0x40; ++i)
	{
		outbuf[i] = inbuf[i] ^ *xorbuf++;
	}

	kirk7(outbuf, outbuf, 0x40, key);

	for (auto i = 0; i < 0x40; ++i)
	{
		outbuf[i] = outbuf[i] ^ *xorbuf++;
	}
}
```

This is the complete one, but from what I see is that the implementation that I did was:
```rust
fn decrypt_kirk_header(outbuf: &mut [u8], inbuf: &[u8], xorbuf: &[u8], key_id: i32) -> Result<(), KirkError>{
    for i in 0..0x40 {
        outbuf[i] = inbuf[i] ^ xorbuf[i];
    }

    kirk7(&mut outbuf[0..0x40], key_id)?;

    for i in 0..0x40 {
        outbuf[i] ^= xorbuf[0x40+i];
    }

    Ok(())
}
```

Is it ok for me to treat xorbuff as a fat pointer rather than an Iterator?
From what I've researched, is ok, and is idiomatic.

xorbuf.cbegin() + 0x10: cbegin() returns a std::array<u8, 0x90>::const_iterator pointing to index 0. and because std::array provides random access iterators, + 0x10 advances it by 16 bytes and lands into a new const_iterator pointing at xorbuf[0x10].
So in order to do make the translation correctly, I gotta make sure that I'm sending the correct offsets from oubtuff!!!

### Last piece
```cpp
if (sceUtilsBufferCopyWithRange(outbuf, size, reinterpret_cast<u8*>(header), size - offset, KIRK_CMD_DECRYPT_PRIVATE) != 0)
```
So basically what we are doing here is calling a function called `sceUtilsBufferCopyWithRange`. Let's remember what this function does:

```cpp
int sceUtilsBufferCopyWithRange(u8* outbuff, int outsize, u8* inbuff, int insize, int cmd);
```
so it takes outbuff, outsize, then inbuff, insize and then finally the command that specifies what exactly does. Let's see what's the value of `KIRK_CMD_DECRYPT_PRIVATE`:
```cpp
#define KIRK_CMD_DECRYPT_PRIVATE 1
```
Let's see how it behaves inside:
```cpp
int sceUtilsBufferCopyWithRange(u8* outbuff, int outsize, u8* inbuff, int insize, int cmd)
{
  switch(cmd)
  {
    case KIRK_CMD_DECRYPT_PRIVATE: return kirk_CMD1(outbuff, inbuff, insize); break;
    // more cases

```
Ok now I think I remember what this function does. So for `KIRK_CMD_DECRYPT_PRIVATE` calls `kirk_CMD1(outbuff, inuff, insize)`. Interesting, I think I have implemented `kirk_CMD1()`... I have it unimplemented, I remember why: It was because of the ecdsa and why I moved all the logic intro deprecated.

I have to dissect and see exactly what the code does (`kirk_CMD1`) cause I can barely remember.
1. Creates a header by reinterpreting cast to inbuff (zero-copy)
2. Creates a keys header_keys (`&[u8; 32]`)
3. Creates an AES context
4. Performs 3 conditionals:
    - `if (size < 0x90) return invalid size;`
    - `if (is_kirk_initialized == 0) return not_initialized;`
    - `if (header->mode != KIRK_MODE_CMD1) return KIRK_INVALID_MODE;`
5. Calls `AES_cbc_decrypt(&aes_kirk1, inbuff (u8*)&keys, 16*2);` which comments //decrypt AES & CMAC KEY to temp buffer

But wait, before reverse engineering the conditional, We have to see if g_checkEsda is being modified from 0 (initialization) to 1. Let's trace the function positionet at decrypt_type6:

**entry path for a .psp / eboot.bin**
pspDecryptPRX (PrxDecrypter.cpp:1077):

```cpp
kirk_init();              // :1079
...
pspDecryptType0(...);     // :1085  (fails for type6)
pspDecryptType1(...);     // :1093
pspDecryptType2(...);     // :1101
pspDecryptType5(...);     // :1109
pspDecryptType6(...);     // :1117  succeeds for type6
```
Initialization of g_checkEcdsa
`libkirk/kirk_engine.c:35:`
`int g_checkEsda = 0`

A global with an explicit 0 initializer.

- kirk_init() (:665) → kirk_init2() (:670) initializes g_fuse90, g_fuse94, sets aes_kirk1, and sets is_kirk_initialized = 1 (:702-709). It does not touch `g_checkEcdsa`.
- None of pspDecryptType0..6, PRXType6::decrypt, kirk7, or sceUtilsBufferCopyWithRange touch it either.

**Verdict:**
g_checkEcdsa == 0 always — it is initialized to 0 and never modified anywhere in the program.

**Therefore, I can skip the entire conditional and implement this:**
```cpp
AES_set_key(&k1, keys.AES, 128);
AES_cbc_decrypt(&k1, inbuff+sizeof(KIRK_CMD1_HEADER)+header->data_offset, outbuff, header->data_size);  

return KIRK_OPERATION_SUCCESS;
```











