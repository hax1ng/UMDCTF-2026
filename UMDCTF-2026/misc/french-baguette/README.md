# French Baguette

**Category:** Misc / Rev | **Difficulty:** Extreme | **Flag:** `UMDCTF{la_pente_died_a_painful}`

## TL;DR

You're given a tiny neural network (LeNet-5) and the gradient it produced after one training step on an unknown 25×25 pixel image. The image is a QR code encoding the flag. Recover the image from the gradient — a [Deep Leakage from Gradients](https://arxiv.org/abs/1906.08935) (DLG) attack. The twist: textbook DLG plateaus at 90% accuracy on binary inputs through max-pooling networks, which isn't enough to decode the QR. The solution is to exploit the rigid structure of the QR format itself to pin ~340 of the 625 pixels to known values before optimization even starts, collapsing the loss through the academic floor in a single phase.

## What We're Given

```
french-baguette   x86-64 ELF binary (~30 KB)
model.dat         LeNet-5 weights (~415 KB, raw float64)
grad.dat          Gradients (~415 KB, same shape as model.dat)
lenet.c, lenet.h, main.c   Full C source for the binary
```

The challenge description is the source code — no flavor text, no hints. Read `main.c` and you get the entire story in three lines:

```c
LeNet5 grad = Gradient(lenet, *flag, 6);   // forward+backward, label=6
save(&grad, "grad.dat");
```

Someone loaded a 25×25 grayscale image from `flag.data`, ran one forward pass through a LeNet-5 classifier with label 6, computed the gradient of the loss with respect to every weight in the model, and saved that gradient. The image itself was not saved. Our job is to run the whole thing in reverse.

The model has 51,902 float64 parameters, split across three conv layers, two fully-connected layers, and their biases. The `grad.dat` file is the same 51,902 doubles — the gradient of each parameter. Two giant blobs of floating-point numbers and one missing image.

## Background: Why Gradients Leak the Input

When you train a neural network, you compute the gradient of the loss with respect to the weights. The key thing is that this gradient is derived *from the input*. The input flows forward through the network; the gradient flows backward. So the gradient encodes information about the input, and sometimes — with enough cleverness — you can invert that encoding.

The standard [DLG attack](https://arxiv.org/abs/1906.08935) (Zhu et al., 2019) does exactly this: treat the input pixels as unknowns, define a loss function equal to the squared distance between "gradient produced by your guess" and "the actual gradient", then minimize that loss with gradient descent. If you find an input where this loss is zero, you've recovered the original.

This attack is well-known in the federated learning security community — it's why sharing raw gradients in distributed training is considered a privacy risk. But as we were about to learn, it works *much* better on continuous image inputs than on binary ones.

## Initial Recon: Reading the Source

The C source is a fairly clean implementation of LeNet-5, the classic Yann LeCun digit-recognition network from 1998. The architecture, reconstructed from `lenet.h`:

```
Input (1, 32, 32)                           ← 25×25 flag, zero-padded to 32×32
  → Conv1 5×5 (1→6 channels) + ReLU  → (6, 28, 28)   layer1
  → MaxPool 2×2                       → (6, 14, 14)   layer2
  → Conv2 5×5 (6→16 channels) + ReLU → (16, 10, 10)  layer3
  → MaxPool 2×2                       → (16, 5, 5)    layer4
  → Conv3 5×5 (16→120) + ReLU        → (120, 1, 1)   layer5  (acts as FC)
  → FC (120→10) + Softmax             → 10 class scores
```

The 25×25 input (`flag.data`) is first z-score normalized — mean and std computed over all 625 raw bytes — then placed at `buf[2:27, 2:27]` in a 32×32 zero-padded buffer before entering the network.

Checking the UMDCTF public challenge archive, we find this challenge appeared in 2023 with the same `model.dat` (byte-identical, md5 verified) and known flag `UMDCTF{lECun_gRAd1en7t5_l3Ak3d}` with known `flag.data`. That 2023 archive becomes our ground-truth validation harness: any pipeline step that can't reproduce the 2023 flag cannot be trusted on the 2026 version.

### Gotchas That Ate Hours

Before getting into the solve phases, here are the implementation traps that need mentioning — each one silently produces wrong results and can burn hours of debugging.

**C weight layout vs. PyTorch.** The C struct stores conv weights as `[in, out, h, w]`, the opposite of PyTorch's `[out, in, h, w]`. Same swap for FC: C uses `[in, out]`, PyTorch uses `[out, in]`. Every weight and gradient tensor needs a transpose before use. Missing this gives you a network that computes something but not the right thing.

**Gradient sign is flipped.** The `softmax()` function in `lenet.c` stores `delta = onehot - softmax` — the *negative* of what textbook cross-entropy backprop produces (which is `softmax - onehot`). So every gradient in `grad.dat` has the wrong sign. Fix: negate `grad.dat` before comparing. This one is invisible unless you check the math.

**Non-standard softmax scaling.** The C softmax computes `delta = softmax * (onehot - softmax - inner)` for a non-obvious `inner` term. This scales every gradient by roughly 0.09 compared to a standard CE implementation. Doesn't break the algebra — the scaling is constant across all parameters — but you have to mirror it exactly when synthesizing comparison gradients.

**Z-score normalization is input-dependent.** Because the normalization mean and std are computed from the 25×25 raw bytes, and those bytes are either 0x00 or 0xFF (binary image), flipping *any* pixel changes the normalization for *every* pixel. The solver has to replicate this exactly rather than treating normalization as a preprocessing constant.

**The QR is photo-negative.** In `flag_2023.data`, white (0xFF) = foreground modules, black (0x00) = background — the opposite of visual convention. The 2026 image inherits the same orientation.

**Stale `grad.dat`.** During the solve, two different `grad.dat` files accumulated (the canonical one at md5 `c07f4e27...` and an older copy at `7465edfa...`). They produce different gradients and correspond to different hypothetical inputs. Always hash-check the input files before a long optimization run.

## Phase 1: Algebraic Activation Recovery (`analytic.py`)

Before reaching for gradient descent, there's something better available: the gradient is mathematically structured, and part of it can be *inverted exactly*.

The gradient of the FC layer's weights has a clean factored form:

```
∂L/∂W_fc[i, j] = layer5[i] · err_out[j]
```

Here `layer5[i]` is the pre-softmax activation at position `i`, and `err_out[j]` is the softmax delta at output `j`. But `err_out` is *literally saved in `grad.dat`* — it's the bias gradient for the output layer. So:

```
layer5[i] = ∂L/∂W_fc[i, j*] / err_out[j*]    (pick any j* where err_out[j*] ≠ 0)
```

One division. No optimization. We get `layer5` exactly for free.

The same trick on the conv3 weight gradient recovers `layer4` (the 16×5×5 = 400 activations just before the final convolutional layer):

```
∂L/∂W_conv3[x, y, ky, kx] = layer4[x, ky, kx] · err_layer5[y]
→ layer4[x, ky, kx] = ∂L/∂W_conv3[x, y*, ky, kx] / err_layer5[y*]
```

Validation on the 2023 ground truth: `max |analytic_layer4 - forward(true_input)| = 5.55e-16`. That's floating-point machine epsilon — the recovery is exact to within IEEE-754 rounding. This also gives a free label check: `argmin(err_out) = 6`, confirming the hardcoded label without touching the binary.

This analytic recovery is a genuinely underused trick. Most DLG papers in the literature go straight to optimization when closed-form recovery is available for the FC layers.

## Phase 2: Textbook DLG — The "Floor" (`solve_v9.py`)

With `layer4` in hand, the hope was that matching `layer4` directly would be easier than matching the full gradient. It wasn't — same plateau, same wrong basin. So: fall back to full-gradient DLG.

The setup: run 1024 parallel chains of random 25×25 binary images. For each, compute the forward+backward pass, compare the resulting gradient to `grad.dat`, minimize the MSE. The binary constraint is handled with the [straight-through estimator](https://arxiv.org/abs/1308.3432) — during the forward pass, each pixel is snapped to its nearest value in {0, 255} using `sign(z)`; during the backward pass, the gradient passes through as if no snapping happened. This lets Adam update the "soft" pixel values continuously while keeping the forward pass binary.

Result after a few thousand steps, across dozens of independent runs with up to 4096 chains:

```
best binary loss = 0.032
```

The recovered images visually look like QR codes. But pyzbar, zxing, wechat-qr, and cv2.QRCodeDetector all fail to decode them.

Validating against 2023: at loss 0.032, roughly **10% of cells are wrong**. QR Reed-Solomon at Version 2, Error Correction Level L can recover from at most ~5 byte errors out of 44 codewords — you need about 93.5% bit accuracy. We have 90%. This is the "DLG floor," an academic-known result for binary-input max-pool networks. We cannot grind past it by running longer or with more chains.

As a sanity check, feeding the *true* 2023 flag image into the pipeline gives loss = `1.08e-29`. Machine zero. The global minimum is reachable in principle. The optimizer just can't navigate the maxpool nullspace from a random starting point.

## Phase 3: Trying to Go Deeper Algebraically (Dead End)

If the algebra recovered `layer4` perfectly, why not do the same for `layer2` (6-channel × 14×14 = 1176 values)? The math is similar — the conv2 weight gradient factors as activations × error — except recovering `layer2` requires knowing which pixel "won" each 2×2 max-pool block. There are ~305 of these argmax positions, each a 4-way discrete variable.

We tried coordinate descent over the argmax assignments, scoring each configuration by the NNLS residual (non-negative least squares). It ran for hours and plateaued in the wrong basin. The pathology: many wrong argmax assignments produce near-correct NNLS residuals, so the scoring function doesn't distinguish wrong configurations from right ones. When the *correct* argmax configuration is fed in, the residual collapses to `1.6e-15`. The algebra is sound — the search is just not guided well enough.

Dead end.

## Phase 4: Reverse-Engineering the QR Encoder (`qr_encoder.py`)

Different angle: the flag must be `UMDCTF{<something>}`. If we could enumerate candidates and check each one against `grad.dat`, the true flag would give loss = 0 and everything else would give loss > 0.

Step one: we need to turn flag strings into QR images to test. We reached for the standard Python `qrcode` library and encoded the known 2023 flag. The result disagreed with the actual `flag_2023.data` by **164 out of 389 data cells** — almost half the bits wrong, even with the correct string and parameters.

The author used a custom encoder.

QR codes support multiple encoding modes for data efficiency:
- **Numeric mode:** digits only, 10 bits per 3 digits
- **Alphanumeric mode:** uppercase A-Z, 0-9, and `$%*+-./:` at 11 bits per 2 characters
- **Byte mode:** arbitrary bytes, 8 bits each

Standard Python libraries default to byte mode for anything containing lowercase letters (since `UMDCTF{...}` has a lowercase inner part). The challenge author used **mixed mode**: encode the uppercase `UMDCTF` in alphanumeric (more compact, saves a few bits), then switch to byte mode for `{<inner>}`. The mode indicator bits and character count fields are different between modes, changing the entire downstream bit layout and Reed-Solomon codewords.

To confirm: parsed `flag_2023.data` directly by reading the QR bit-stream through the V2 zigzag order and mask=2 inversion. The raw mode bits read out as:

```
bits 0-3:    0010  → alphanumeric mode
bits 4-12:   000000110  → length = 6
bits 13-45:  "UMDCTF" packed as alphanumeric (5.5 bits/char)
bits 46-49:  0100  → byte mode
bits 50-57:  00011001  → length = 25
bits 58+:    "{lECun_gRAd1en7t5_l3Ak3d}" as raw bytes
```

Mixed mode. Wrote `qr_encoder.py` to replicate this exactly, ran it on the 2023 flag: Hamming distance 0 from `flag_2023.data`. Bit-exact reproduction.

For the 2026 challenge, reading the format info from the partially-recovered QR: EC level=L, mask=4 (versus 2023's mask=2).

## Phase 5: Hill Climbing on Flag Strings (Also a Dead End)

With the encoder in hand, we ran the gradient oracle: for each candidate flag string, encode to QR, forward+backward through LeNet, compare to `grad.dat`.

Tried 38,000+ themed candidates (baguette, lecun, gradient, french, mont dieu, pain au chocolat variants, leet-speak permutations...). Best loss: 0.097. Completely noise-level strings.

Tried 1,200+ random-restart hill climbs: start with a random 25-char inner string, iteratively try every alphanumeric character at every position, keep the best single-character edit. After overnight runs: six distinct local minima, all in the 0.07-0.10 loss range, all decoding to nonsense.

The obvious pun guess — `UMDCTF{lECun_b4gu3tt3s_l3Ak3d}`, extending 2023's style — scored 4.61 (highest of any guess, i.e., furthest from truth), which felt significant but turned out to mean nothing.

Why doesn't character-by-character hill climbing work? Each single-character change to the inner text modifies ~30-50 cells in the QR, because Reed-Solomon error-correction propagates changes across codewords. The loss landscape doesn't decompose by character — you can't fix one character at a time and converge to the answer.

**The critical lesson here**: "lowest loss among my guesses" is not "the answer." The true flag gives loss = `1e-29` (machine zero). Everything else gives loss `0.03-0.10`. There's no smooth gradient connecting them — the correct input lives in its own isolated basin, and anything else is noise. If we'd submitted the "best-scoring guess," it would have been wrong.

## Phase 6: Pinning the Known Structure — The Winning Move (`solve_v11.py`)

The key realization that breaks everything open: **the input isn't 625 free bits**. It's a QR-encoded string in a very specific format, and the QR format itself determines the vast majority of those bits regardless of the flag content.

For any `UMDCTF{<25-byte-content>}` flag encoded as mixed-mode V2-L with mask=4:

**QR structural template (236 cells):** Every QR V2 code has the same fixed pattern of finder patterns (the three corner squares), separators, timing rows, the alignment pattern, and the dark module. These 236 cells are fully determined by the QR version — they're the same for any 25×25 V2 QR code, regardless of content.

**Format info (30 cells):** The two copies of the format information strip (encoding EC level=L and mask=4) are determined by those choices. We read these off the partial DLG recovery.

**Flag format framing (~80 cells):** Given that the flag is `UMDCTF{<25 bytes>}`, we know:
- The alphanumeric mode marker: `0010` (4 bits fixed)
- The character count `6`: 9 bits fixed
- The encoded `UMDCTF` characters: 33 bits fixed (alphanumeric packing is deterministic)
- The byte mode switch: `0100` (4 bits fixed)
- The byte count `25`: 8 bits fixed
- The opening `{` (0x7B): 8 bits fixed
- The closing `}`, terminator, and first padding byte: ~16 bits fixed at the end

That's about 80 bits of the data codeword region pinned by the flag format alone.

**Total: roughly 340 of 625 cells are fully determined before the solver starts.** Only ~285 cells are actual unknowns — precisely the cells corresponding to the ECC and the inner text of the flag.

The implementation in `solve_v11.py` is the same gradient-matching optimizer as before, but with all ~340 known cells hard-clamped to their correct values throughout optimization. They never change — the optimizer only has ~285 degrees of freedom. The result:

```
step     0  bin_min = 4.68e-02
step  1000  bin_min = 3.01e-02
step  2000  bin_min = 2.73e-02
step  4000  bin_min = 1.56e-02
step  5000  bin_min = 4.45e-03
step  6000  bin_min = 2.67e-03
step  7000  bin_min = 1.79e-03
*** DECODED step 5500: UMDCTF{la_pente_died_a_painful} ***
```

The loss collapses through the floor in a single smooth descent. Why? The DLG floor existed because the max-pool argmax positions were ambiguous — many different inputs produce the same layer4, giving the optimizer no signal to distinguish them. The structural cells we pinned happen to break that symmetry: with 340 cells fixed, many of those ambiguous "equivalent" inputs are no longer reachable, and the gradient signal from the remaining ~285 cells is sufficient to uniquely identify the answer.

Reed-Solomon decode of the recovered QR: **zero error positions** (`errpos = bytearray(b'')`). The QR is structurally perfect. All three independent decoders (pyzbar/libzbar, zxing-cpp, WeChat QR) decode it to the same string. Not a close call or a borderline RS correction.

![Recovered QR code encoding the flag](proof/recovered_flag.png)

## Running It and the Verification Proof

With `UMDCTF{la_pente_died_a_painful}` in hand, we built a self-contained verification: `proof/verify.py` re-encodes the flag through `qr_encoder.py`, runs the exact same forward+backward pass through LeNet-5 with `model.dat` weights and label=6, and compares the resulting gradient to `grad.dat` element-by-element.

```
$ python proof/verify.py

FLAG: 'UMDCTF{la_pente_died_a_painful}'

=== VERIFICATION RESULT ===
Max  abs diff vs grad.dat: 4.163336e-17
Mean abs diff vs grad.dat: 4.821339e-19
L2 relative diff: 4.461636e-16
Float64 machine epsilon:   2.220446e-16

[PASS] Gradient reproduction is at machine-epsilon precision.
[PASS] FLAG = 'UMDCTF{la_pente_died_a_painful}' is the unique input that produced grad.dat.
```

The maximum element-wise difference is `4.16e-17` — smaller than float64 machine epsilon (`2.22e-16`). The reproduction matches `grad.dat` to within IEEE-754 rounding error of the C implementation. This is the strongest possible proof: there is no other binary input that could produce this gradient.

The proof mattered beyond academic satisfaction. When we submitted the flag, the platform initially **rejected** it. With `verify.py` in hand, the escalation to organizers was straightforward: "our gradient reproduction matches at max diff 4.16e-17 — this is IEEE-754 rounding error, this flag is correct." After organizer verification, it was accepted. The rejection was a platform-side issue. Without the proof, that conversation would have been much harder.

## The Flag Pun

`la pente` is French for "the slope." As in: the gradient. As in: gradient descent. As in: the slope died a painful death on this challenge, plateauing at 90% for days before we found the structural-prior trick.

The baguette in the challenge name is similarly on-theme: French, painful, and ultimately delicious.

## Key Takeaways

**1. Gradient inversion (DLG) is a real attack with real practical limits.**
A single training-step gradient genuinely leaks enough about the input to often reconstruct it. But the academic literature is also right that binary inputs through max-pooling create a hard floor at ~90% recovery. Both things are true simultaneously, and the difference is whether you have structural priors.

**2. Algebraic recovery beats optimization when the math is there.**
`analytic.py` recovers `layer4` to machine precision in milliseconds with zero GPU hours. The formula `layer5 = grad_fc_weights[:, j] / grad_fc_bias[j]` is five lines of numpy. Many DLG attacks in the literature skip this and optimize where they could divide. Always look for the algebra first.

**3. The DLG floor evaporates with structural priors.**
The jump from 90% (undecodable) to 100% (perfect decode, zero RS errors) happened by pinning 340 of 625 cells. The attack wasn't fundamentally changed — same optimizer, same loss function — just the search space. "Infeasibility" results in the literature often implicitly assume the only thing known about the input is its shape. In practice, attackers know more.

**4. Reverse-engineering a custom encoder is a prerequisite, not an afterthought.**
The 164-bit discrepancy between standard `qrcode` and the challenge's encoder wasn't a minor encoding detail — it was load-bearing. If that RE step had failed, the gradient oracle would have been computing the gradient for the wrong QR code and no amount of optimization would find the right answer.

**5. "Lowest loss among my guesses" is not the oracle.**
The loss landscape has a unique global minimum at the true answer (loss ≈ machine zero) and a sea of local minima at all wrong answers (loss 0.03-0.10). They're not on a smooth continuum. Don't submit the lowest-scoring guess from a hill climb expecting it to be right or close. Only `loss ≈ 0` means anything.

**6. Build the proof before you need it.**
The bit-exact gradient reproduction turned a platform rejection into a five-minute organizer escalation. In any CTF where your answer might be doubted, a self-contained script that mathematically proves the answer is worth building. It takes 30 minutes and it's infinitely better than "trust us."

**7. Use public archives as validation harnesses.**
The 2023 version of this challenge — same model, same encoder, known ground truth — was invaluable. Every pipeline step was validated against the 2023 answer before being trusted on 2026. If you can't reproduce a known answer, you can't trust an unknown one.

---

**Solve scripts:**
- `frech baquette/analytic.py` — exact `layer4` recovery
- `frech baquette/qr_encoder.py` — reverse-engineered mixed-mode QR encoder
- `frech baquette/solve_v9.py` / `solve_v10b.py` — full-gradient DLG with STE (Phase 2)
- `frech baquette/solve_v11.py` — structure-pinned DLG solver (the winner)
- `proof/verify.py` — bit-exact gradient reproduction proof
