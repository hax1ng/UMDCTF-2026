"""
French Baguette - Gradient Inversion (DLG) Attack
==================================================
The binary computes gradients of a LeNet-5 model w.r.t. a single input image (flag).
We recover the image by minimizing ||grad(dummy_input) - real_grad||^2.
"""

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from PIL import Image
import struct

# ------- Load model weights and gradients -------
model_data = np.fromfile('model.dat', dtype=np.float64)
grad_data  = np.fromfile('grad.dat',  dtype=np.float64)

# LeNet-5 parameter layout (all float64 in C code):
# seg1:  150 weights  = C1 conv  6x1x5x5
# seg2: 2400 weights  = C3 conv 16x6x5x5
# seg3: 48000 weights = F5 FC 120x400
# seg4: 1200 weights  = F6 FC 10x120
# bias1:   6 biases for C1
# bias2:  16 biases for C3
# bias3: 120 biases for F5
# bias4:  10 biases for F6
# Total: 51902

def split_params(flat):
    idx = 0
    def take(n): nonlocal idx; v = flat[idx:idx+n]; idx += n; return v
    w1 = take(150).reshape(6, 1, 5, 5)
    w2 = take(2400).reshape(16, 6, 5, 5)
    w3 = take(48000).reshape(120, 400)
    w4 = take(1200).reshape(10, 120)
    b1 = take(6)
    b2 = take(16)
    b3 = take(120)
    b4 = take(10)
    assert idx == 51902, f"idx={idx}"
    return w1, w2, w3, w4, b1, b2, b3, b4


class LeNet5(nn.Module):
    def __init__(self):
        super().__init__()
        self.conv1 = nn.Conv2d(1, 6, 5, padding=0, bias=True)
        self.conv2 = nn.Conv2d(6, 16, 5, padding=0, bias=True)
        self.fc1   = nn.Linear(400, 120, bias=True)
        self.fc2   = nn.Linear(120, 10, bias=True)

    def forward(self, x):
        # C1: conv + relu, then maxpool
        x = F.relu(self.conv1(x))   # 32->28
        x = F.max_pool2d(x, 2)      # 28->14
        # C3: conv + relu, then maxpool
        x = F.relu(self.conv2(x))   # 14->10
        x = F.max_pool2d(x, 2)      # 10->5
        x = x.view(x.size(0), -1)   # 16*5*5=400
        x = F.relu(self.fc1(x))
        x = self.fc2(x)
        return x


def load_weights(net, flat):
    w1, w2, w3, w4, b1, b2, b3, b4 = split_params(flat)
    with torch.no_grad():
        net.conv1.weight.copy_(torch.tensor(w1, dtype=torch.float32))
        net.conv1.bias.copy_(  torch.tensor(b1, dtype=torch.float32))
        net.conv2.weight.copy_(torch.tensor(w2, dtype=torch.float32))
        net.conv2.bias.copy_(  torch.tensor(b2, dtype=torch.float32))
        net.fc1.weight.copy_(  torch.tensor(w3, dtype=torch.float32))
        net.fc1.bias.copy_(    torch.tensor(b3, dtype=torch.float32))
        net.fc2.weight.copy_(  torch.tensor(w4, dtype=torch.float32))
        net.fc2.bias.copy_(    torch.tensor(b4, dtype=torch.float32))


# Build model and load weights
net = LeNet5().float()
load_weights(net, model_data)
net.eval()
# Enable grad for all params (needed for autograd.grad to work)
for p in net.parameters():
    p.requires_grad_(True)

# Convert real gradients to same layout
# C layout: w1, w2, w3, w4, b1, b2, b3, b4
# PyTorch net.parameters() layout: conv1.w, conv1.b, conv2.w, conv2.b, fc1.w, fc1.b, fc2.w, fc2.b
real_grads = split_params(grad_data)
w1_g, w2_g, w3_g, w4_g, b1_g, b2_g, b3_g, b4_g = real_grads

# Reorder to match net.parameters()
real_grad_tensors = [
    torch.tensor(w1_g, dtype=torch.float32).reshape(6, 1, 5, 5),   # conv1.weight
    torch.tensor(b1_g, dtype=torch.float32),                         # conv1.bias
    torch.tensor(w2_g, dtype=torch.float32).reshape(16, 6, 5, 5),  # conv2.weight
    torch.tensor(b2_g, dtype=torch.float32),                         # conv2.bias
    torch.tensor(w3_g, dtype=torch.float32).reshape(120, 400),      # fc1.weight
    torch.tensor(b3_g, dtype=torch.float32),                         # fc1.bias
    torch.tensor(w4_g, dtype=torch.float32).reshape(10, 120),       # fc2.weight
    torch.tensor(b4_g, dtype=torch.float32),                         # fc2.bias
]

# Label is 6 (passed as arg to Gradient in foo: mov $0x6,%ecx)
label = torch.tensor([6], dtype=torch.long)

# ------- DLG / iDLG gradient matching -------
# iDLG: recover label analytically from gradients of last FC layer
# The sign of grad_w[-1] dot sign gives the true label
# We already know label=6, but let's verify
last_fc_grad = real_grad_tensors[6]  # fc2.weight shape (10, 120)
# In iDLG: label = argmin of grad over output neurons
# The gradient of cross-entropy w.r.t. last linear output is (softmax - onehot)
# The last FC weight grad = delta_out^T * h_prev, so sum over h gives delta_out direction
# Negative sum row = the true label (negative because onehot=1 there)
row_sums = last_fc_grad.sum(dim=1)
inferred_label = row_sums.argmin().item()
print(f"Inferred label: {inferred_label} (expected 6)")

# Initialize dummy image (32x32, normalized)
device = torch.device('cpu')
torch.manual_seed(42)

# Start from random noise
dummy_img = torch.randn(1, 1, 32, 32, requires_grad=True, device=device)

criterion = nn.CrossEntropyLoss()

print("Starting gradient inversion...")

def get_dummy_grad_loss(dummy_x):
    """Forward pass, compute grads w.r.t. model params, compare to real grads."""
    params = list(net.parameters())
    out = net(dummy_x)
    loss = criterion(out, label)
    # create_graph=True so we can backprop through the gradient computation
    dummy_grads = torch.autograd.grad(loss, params, create_graph=True)

    real_flat = torch.cat([rg.flatten() for rg in real_grad_tensors])
    dummy_flat = torch.cat([dg.flatten() for dg in dummy_grads])
    return ((dummy_flat - real_flat)**2).sum()


# Use LBFGS for faster convergence (standard in DLG papers)
optimizer = torch.optim.LBFGS([dummy_img], lr=1.0, max_iter=20,
                                line_search_fn='strong_wolfe')

prev_loss = float('inf')
for step in range(300):
    def closure():
        optimizer.zero_grad()
        gl = get_dummy_grad_loss(dummy_img)
        gl.backward()
        return gl

    optimizer.step(closure)

    gl = get_dummy_grad_loss(dummy_img)

    if step % 20 == 0:
        print(f"  step {step:4d}: grad_loss={gl.item():.8e}")
    if gl.item() < 1e-10:
        print(f"  Converged at step {step}")
        break
    prev_loss = gl.item()

print(f"\nFinal grad_loss: {gl.item():.8e}")

# ------- Extract and save recovered image -------
with torch.no_grad():
    img = dummy_img.squeeze().numpy()  # (32,32)

# The C code pads the 25x25 image with 2 pixels on each side into 32x32
# So crop out the center 25x25 (rows 2:27, cols 2:27) — but actually:
# load_input stores at [row+2][col+2] for row,col in 0..24
# So the image data is at indices [2:27, 2:27]
img_center = img[2:27, 2:27]  # 25x25

# The image was z-score normalized: pixel = (raw - mean) / std
# We need to reverse this but we don't know the exact normalization.
# However, the visual content should be visible either way.
# Rescale to 0-255
mn, mx = img.min(), img.max()
img_norm = (img - mn) / (mx - mn + 1e-8)
img_255 = (img_norm * 255).astype(np.uint8)

# Save full 32x32
full_img = Image.fromarray(img_255, mode='L')
full_img.save('recovered_32x32.png')
print("Saved recovered_32x32.png")

# Save cropped 25x25
mn2, mx2 = img_center.min(), img_center.max()
c_norm = (img_center - mn2) / (mx2 - mn2 + 1e-8)
c_255  = (c_norm * 255).astype(np.uint8)
crop_img = Image.fromarray(c_255, mode='L')
crop_img.save('recovered_25x25.png')
print("Saved recovered_25x25.png")

# Also save a larger version for readability
big = crop_img.resize((250, 250), Image.NEAREST)
big.save('recovered_25x25_big.png')
print("Saved recovered_25x25_big.png")

# Also try upscaling with LANCZOS
big2 = crop_img.resize((500, 500), Image.LANCZOS)
big2.save('recovered_25x25_big_smooth.png')
print("Saved recovered_25x25_big_smooth.png")
