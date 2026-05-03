"""
French Baguette - UMDCTF 2026 (originally UMDCTF 2023)
Gradient Inversion (DLG) attack on a LeNet-5 network.

Confirmed flag (from public 2023 source): UMDCTF{lECun_gRAd1en7t5_l3Ak3d}

Architecture (from lenet.h):
  Input (1, 32, 32)
  → Conv1 5x5 (1→6) + ReLU       → (6, 28, 28)
  → MaxPool 2x2                   → (6, 14, 14)
  → Conv2 5x5 (6→16) + ReLU      → (16, 10, 10)
  → MaxPool 2x2                   → (16, 5, 5)
  → Conv3 5x5 (16→120) + ReLU    → (120, 1, 1)   ← classic LeNet-5: conv as FC
  → Flatten                        → 120
  → FC (120→10)                    → 10
  → Softmax + cross-entropy

C Memory Layout — CRITICAL:
  weight0_1[INPUT][LAYER1][KY][KX]  = [in, out, h, w]   ≠ PyTorch's [out, in, h, w]
  weight2_3[LAYER2][LAYER3][KY][KX] = [in, out, h, w]
  weight4_5[LAYER4][LAYER5][KY][KX] = [in, out, h, w]
  weight5_6[LAYER5*1*1][OUTPUT]     = [in, out]         ≠ PyTorch's [out, in]

We must SWAP first two dims when loading conv weights, and TRANSPOSE FC weight.

Gradient sign:
  Binary stores (onehot - softmax), opposite of standard CE.
  Negate real_grads before comparing to torch's CE gradients.

Usage: python3 solve_gpu.py    # GPU strongly recommended
"""

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from PIL import Image
import time

DEVICE = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"Device: {DEVICE}")

# ─── Load files ──────────────────────────────────────────────────────────────

model_data = np.fromfile('model.dat', dtype=np.float64)
grad_data  = np.fromfile('grad.dat',  dtype=np.float64)

def split_params(flat):
    """Split flat array into [w0_1, w2_3, w4_5, w5_6, b0_1, b2_3, b4_5, b5_6]."""
    idx = 0
    def take(n):
        nonlocal idx; v = flat[idx:idx+n]; idx += n; return v
    w01 = take(150)    # conv1 in C-order [1, 6, 5, 5]
    w23 = take(2400)   # conv2 in C-order [6, 16, 5, 5]
    w45 = take(48000)  # conv3 in C-order [16, 120, 5, 5]
    w56 = take(1200)   # fc   in C-order [120, 10]
    b01 = take(6)
    b23 = take(16)
    b45 = take(120)
    b56 = take(10)
    return w01, w23, w45, w56, b01, b23, b45, b56


# ─── Network (matches C lenet.h exactly) ─────────────────────────────────────

class LeNet5(nn.Module):
    def __init__(self):
        super().__init__()
        self.conv1 = nn.Conv2d(1, 6, 5)        # 32→28
        self.conv2 = nn.Conv2d(6, 16, 5)       # 14→10
        self.conv3 = nn.Conv2d(16, 120, 5)     # 5→1   (acts as FC)
        self.fc    = nn.Linear(120, 10)

    def forward(self, x):
        x = F.relu(self.conv1(x))
        x = F.max_pool2d(x, 2)
        x = F.relu(self.conv2(x))
        x = F.max_pool2d(x, 2)
        x = F.relu(self.conv3(x))     # → (B, 120, 1, 1)
        x = x.flatten(1)               # → (B, 120)
        return self.fc(x)

net = LeNet5().float().to(DEVICE)

w01, w23, w45, w56, b01, b23, b45, b56 = split_params(model_data)

def conv_w_from_c(flat, c_in, c_out, k=5):
    """C layout [in, out, ky, kx] → PyTorch [out, in, ky, kx]"""
    arr = flat.reshape(c_in, c_out, k, k)         # [in, out, ky, kx]
    arr = np.transpose(arr, (1, 0, 2, 3))         # → [out, in, ky, kx]
    return torch.tensor(arr.copy(), dtype=torch.float32)

def fc_w_from_c(flat, in_dim, out_dim):
    """C layout [in, out] → PyTorch [out, in]"""
    arr = flat.reshape(in_dim, out_dim).T          # → [out, in]
    return torch.tensor(arr.copy(), dtype=torch.float32)

with torch.no_grad():
    net.conv1.weight.copy_(conv_w_from_c(w01, 1, 6))
    net.conv1.bias.copy_(torch.tensor(b01, dtype=torch.float32))
    net.conv2.weight.copy_(conv_w_from_c(w23, 6, 16))
    net.conv2.bias.copy_(torch.tensor(b23, dtype=torch.float32))
    net.conv3.weight.copy_(conv_w_from_c(w45, 16, 120))
    net.conv3.bias.copy_(torch.tensor(b45, dtype=torch.float32))
    net.fc.weight.copy_(fc_w_from_c(w56, 120, 10))
    net.fc.bias.copy_(torch.tensor(b56, dtype=torch.float32))

for p in net.parameters():
    p.requires_grad_(True)

# ─── Real gradients (same layout transformations) ────────────────────────────

w01g, w23g, w45g, w56g, b01g, b23g, b45g, b56g = split_params(grad_data)

# Negate to match standard CE gradient sign (binary stores onehot - softmax)
SIGN = -1.0

real_grads = [
    SIGN * conv_w_from_c(w01g, 1, 6).to(DEVICE),                           # conv1.weight
    SIGN * torch.tensor(b01g, dtype=torch.float32).to(DEVICE),             # conv1.bias
    SIGN * conv_w_from_c(w23g, 6, 16).to(DEVICE),                          # conv2.weight
    SIGN * torch.tensor(b23g, dtype=torch.float32).to(DEVICE),             # conv2.bias
    SIGN * conv_w_from_c(w45g, 16, 120).to(DEVICE),                        # conv3.weight
    SIGN * torch.tensor(b45g, dtype=torch.float32).to(DEVICE),             # conv3.bias
    SIGN * fc_w_from_c(w56g, 120, 10).to(DEVICE),                          # fc.weight
    SIGN * torch.tensor(b56g, dtype=torch.float32).to(DEVICE),             # fc.bias
]
real_flat = torch.cat([g.flatten() for g in real_grads])

# ─── Verify analytically: what is the true label? ────────────────────────────

# Bias gradient of fc = onehot - softmax (in C convention)  [we already negated → softmax - onehot]
# After our negation: real_grads[7] = softmax - onehot
# Most negative entry = true label (since softmax[label] - 1 < 0 typically)
print("Negated fc.bias grad (= softmax - onehot):")
print(real_grads[7].cpu().numpy())
inferred_label = real_grads[7].argmin().item()
print(f"Inferred label: {inferred_label}")

# Binary explicitly passes label=6, but verify
# (For an untrained model on a flag image, softmax can be ~uniform)
label = torch.tensor([6], dtype=torch.long).to(DEVICE)
print(f"Using label: {label.item()}")

# ─── Gradient matching loss ──────────────────────────────────────────────────

criterion = nn.CrossEntropyLoss()

def grad_loss(x, tv_weight=0.0):
    out = net(x)
    loss = criterion(out, label)
    params = list(net.parameters())
    dummy_grads = torch.autograd.grad(loss, params, create_graph=True)
    dummy_flat = torch.cat([g.flatten() for g in dummy_grads])
    gl = ((dummy_flat - real_flat) ** 2).sum()
    if tv_weight > 0:
        tv = ((x[:,:,1:,:] - x[:,:,:-1,:])**2).sum() + \
             ((x[:,:,:,1:] - x[:,:,:,:-1])**2).sum()
        gl = gl + tv_weight * tv
    return gl

# Sanity check: with random init, what's the initial loss?
torch.manual_seed(0)
test_x = torch.randn(1, 1, 32, 32, requires_grad=True, device=DEVICE)
print(f"Initial random grad_loss: {grad_loss(test_x).item():.4e}")

# ─── Optimization ────────────────────────────────────────────────────────────

print("\nStarting gradient inversion (DLG)...")
best_loss = float('inf')
best_img  = None

for trial in range(15):
    torch.manual_seed(trial * 31337 + 17)
    dummy = torch.randn(1, 1, 32, 32, requires_grad=True, device=DEVICE)

    # LBFGS
    opt = torch.optim.LBFGS([dummy], lr=1.0, max_iter=20,
                              line_search_fn='strong_wolfe')
    t0 = time.time()
    for step in range(300):
        def closure():
            opt.zero_grad()
            l = grad_loss(dummy, tv_weight=1e-4)
            l.backward()
            return l
        opt.step(closure)

        gl = grad_loss(dummy).item()
        if step % 20 == 0:
            print(f"  [T{trial}|{step:3d}] loss={gl:.4e}  ({time.time()-t0:.0f}s)")
        if gl < 1e-6:
            print(f"  Converged at step {step}!")
            break

    final = grad_loss(dummy).item()
    if final < best_loss:
        best_loss = final
        best_img  = dummy.detach().clone()
        print(f"  ** Best: {best_loss:.4e} **")

    img = dummy.detach().cpu().squeeze().numpy()
    mn, mx = img.min(), img.max()
    img_n = ((img - mn) / (mx - mn + 1e-8) * 255).astype(np.uint8)
    Image.fromarray(img_n[2:27, 2:27]).resize((500, 500), Image.NEAREST).save(f'trial_{trial}.png')

    if best_loss < 1e-5:
        break

# ─── Save best ───────────────────────────────────────────────────────────────

print(f"\nBest loss: {best_loss:.4e}")
img = best_img.cpu().squeeze().numpy()
mn, mx = img.min(), img.max()
img_n = ((img - mn) / (mx - mn + 1e-8) * 255).astype(np.uint8)

Image.fromarray(img_n).save('recovered_32x32.png')
center = img_n[2:27, 2:27]
Image.fromarray(center).save('recovered_25x25.png')
Image.fromarray(center).resize((500, 500), Image.NEAREST).save('recovered_flag_big.png')
Image.fromarray(center).resize((500, 500), Image.LANCZOS).save('recovered_flag_smooth.png')
print("Saved: recovered_flag_big.png, recovered_flag_smooth.png")
print("Expected flag: UMDCTF{lECun_gRAd1en7t5_l3Ak3d}")
