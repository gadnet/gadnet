import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

OUT = Path(sys.argv[1])
SOURCE = Path(__file__).with_name("chameleon-source.jpeg")
FRAME = (63, 48, 705, 818)
OUT_SIZE = (480, 576)
SS = 4

PAPER = 250.0
NEAR_EYE = (319, 225.5, 44, 45.5)
FAR_EYE = [
    (133, 212), (136, 195), (145, 181), (157, 173), (172, 171), (175, 180),
    (175, 192), (172, 203), (166, 218), (159, 235), (154, 247), (147, 246),
    (140, 235), (134, 222),
]  # fmt: skip
PAPER_SEEDS = [(2, 2), (200, 400), (545, 530), (575, 545)]
ARM = [
    (105, 318), (146, 322), (152, 319.5), (162, 319.5), (168, 324), (170, 332), (168, 340),
    (172, 352), (184, 352), (191, 359),
    (192, 362), (188, 385), (191, 438), (222, 405), (229, 402), (233, 402), (233, 480), (228, 500),
    (170, 525), (105, 525),
]  # fmt: skip
TAIL = [
    (454, 594), (446, 611), (443, 620), (449, 640), (456, 660), (459, 680),
    (460, 700), (456, 735), (681, 740), (681, 470), (480, 470), (462, 590),
]  # fmt: skip
FOREARM = [
    (405, 481), (400, 485.5), (390, 497), (380, 507), (370, 516), (360, 523), (352, 523),
    (337.5, 520.5), (320, 521.5), (305, 521), (298, 524), (293.5, 530), (294, 537.5),
    (298.5, 543), (292.5, 552.5), (286, 565), (285, 572.5), (289, 579.5), (297.5, 581),
    (306, 578), (316, 567.5), (331, 563), (321, 577.5), (317, 591), (319, 601), (327.5, 606),
    (337.5, 604), (345, 595), (351, 584), (360, 579), (376, 575.5), (382.5, 569), (389, 561),
    (405, 556), (422.5, 547.5), (440, 535), (455, 519), (466, 497.5), (467.5, 490),
    (464, 480), (450, 477), (436, 474), (418, 475),
]  # fmt: skip
ELBOW = (436, 491)
HAND_SHADOW = [
    (296, 576), (299, 590), (306, 595), (316, 594), (322, 600), (329, 608), (333, 616),
    (341, 620), (351, 614), (358, 603), (368, 597), (367, 572), (330, 558),
]  # fmt: skip

src = Image.open(SOURCE).convert("RGB")
W, H = src.size


def polygon(points, blur=0.6):
    mask = Image.new("L", (W * SS, H * SS), 0)
    ImageDraw.Draw(mask).polygon([(x * SS, y * SS) for x, y in points], fill=255)
    return mask.resize((W, H), Image.LANCZOS).filter(ImageFilter.GaussianBlur(blur))


def ellipse(cx, cy, rx, ry):
    mask = Image.new("L", (W * SS, H * SS), 0)
    box = [(cx - rx) * SS, (cy - ry) * SS, (cx + rx) * SS, (cy + ry) * SS]
    ImageDraw.Draw(mask).ellipse(box, fill=255)
    return mask.resize((W, H), Image.LANCZOS)


def as_float(mask):
    return np.asarray(mask, dtype=float) / 255


def cut_out():
    rgb = np.asarray(src, dtype=float)
    light = Image.fromarray(((rgb.min(axis=2) > 222) * 255).astype(np.uint8)).copy()
    for seed in PAPER_SEEDS:
        if light.getpixel(seed) == 255:
            ImageDraw.floodfill(light, seed, 128)
    paper = Image.fromarray(((np.asarray(light) == 128) * 255).astype(np.uint8))
    near = np.asarray(paper.filter(ImageFilter.MaxFilter(7))) > 0
    alpha = np.ones((H, W))
    edge = np.clip((PAPER - 8 - rgb.mean(axis=2)) / (PAPER - 30), 0, 1)
    alpha[near] = edge[near]
    alpha[np.asarray(paper) > 0] = 0
    ink = np.clip(
        (rgb - (1 - alpha[..., None]) * PAPER) / np.maximum(alpha, 0.05)[..., None],
        0,
        255,
    )
    return np.where(near[..., None], ink, rgb), alpha


def save(name, rgb, alpha, box=FRAME, size=OUT_SIZE):
    rgba = np.dstack([rgb, np.clip(alpha, 0, 1) * 255]).round().astype(np.uint8)
    x0, y0, x1, y1 = box
    frame = Image.new("RGBA", (x1 - x0, y1 - y0))
    frame.paste(Image.fromarray(rgba, "RGBA"), (-x0, -y0))
    small = frame.convert("RGBa").resize(size, Image.LANCZOS).convert("RGBA")
    small.save(OUT / f"chameleon-{name}.png", optimize=True)


def flat(color):
    return np.broadcast_to(np.array(color, dtype=float), (H, W, 3)).copy()


def over(rgb, color, mask):
    return rgb * (1 - mask[..., None]) + np.array(color, dtype=float) * mask[..., None]


rgb, alpha = cut_out()
arm_mask = as_float(polygon(ARM))
tail_mask = as_float(polygon(TAIL))
tail_wide = as_float(polygon([(448, 580), (430, 603), *TAIL[2:-1], (466, 580)]))
near_hole = as_float(ellipse(*NEAR_EYE))
far_hole = as_float(polygon(FAR_EYE))

eyes = over(rgb, (254, 251, 222), as_float(ellipse(321, 225, 20, 23)))
far_pupil_old = as_float(
    polygon([(146, 188), (172, 188), (174, 200), (166, 219), (161, 231), (146, 228)])
)
eyes = over(eyes, (252, 248, 214), far_pupil_old)
eyes_mask = np.maximum(
    as_float(
        Image.fromarray((near_hole * 255).astype(np.uint8)).filter(
            ImageFilter.MaxFilter(5)
        )
    ),
    as_float(
        Image.fromarray((far_hole * 255).astype(np.uint8)).filter(
            ImageFilter.MaxFilter(5)
        )
    ),
)
save("eyes", eyes, eyes_mask)

pupils = {}
for name, ball, glint in (
    ("pupil-near", (320.5, 225, 17, 19.5), (312.5, 215, 6, 6.5)),
    ("pupil-far", (161, 211, 12.5, 17.5), (156.5, 200, 4.7, 5)),
):
    pupils[name] = (
        over(flat((4, 8, 6)), (255, 255, 255), as_float(ellipse(*glint))),
        as_float(ellipse(*ball)),
    )
    save(name, *pupils[name])

yy, xx = np.mgrid[0:H, 0:W]
meet = np.where(
    xx < 220,
    211 + 4 * (1 - ((xx - 155) / 22.0) ** 2),
    226 + 8 * (1 - ((xx - 319) / 44.0) ** 2),
)
shade = np.clip(np.abs(yy - meet) / 45, 0, 1)[..., None]
upper = np.array([118.0, 180, 92]) * (1 - shade) + np.array([164.0, 212, 108]) * shade
lower = np.array([150.0, 204, 104]) * (1 - shade) + np.array([98.0, 162, 94]) * shade
crease = np.clip(4 - np.abs(yy - meet), 0, 1)
holes = np.maximum(near_hole, far_hole)
lids = {
    "lids-top": (
        over(upper, (6, 14, 8), crease),
        holes * np.clip(meet + 3.5 - yy, 0, 1),
    ),
    "lids-bottom": (
        over(lower, (6, 14, 8), crease),
        holes * np.clip(yy - meet + 3.5, 0, 1),
    ),
}
for name, layer in lids.items():
    save(name, *layer)

tail_rgb, tail_alpha = rgb.copy(), alpha * tail_wide
seam = {620: 449, 640: 456, 660: 464, 680: 467, 700: 467, 722: 465}
for y in range(612, 724):
    x = int(np.interp(y, list(seam), list(seam.values())))
    tail_rgb[y, x - 24 : x] = rgb[y, x]
    tail_alpha[y, x - 24 : x] = alpha[y, x]
save("tail", tail_rgb, tail_alpha)

arm_rgb, arm_alpha = rgb.copy(), alpha * arm_mask
stump = [(226, 408), (250, 392), (250, 462), (226, 478)]
arm_rgb = over(
    arm_rgb, (2, 4, 2), as_float(polygon(stump)) * (np.mgrid[0:H, 0:W][1] > 229)
)
inner = [(226, 416), (252, 400), (252, 453), (226, 469)]
arm_rgb = over(
    arm_rgb, (95, 154, 100), as_float(polygon(inner)) * (np.mgrid[0:H, 0:W][1] > 228)
)
arm_alpha = np.maximum(arm_alpha, as_float(polygon(stump)))
save("arm", arm_rgb, arm_alpha)


def grown(points, size):
    return as_float(polygon(points).filter(ImageFilter.MaxFilter(size)))


def forearm_layer():
    core = as_float(polygon(FOREARM).filter(ImageFilter.MinFilter(9)))
    ink = np.clip((115 - rgb.mean(axis=2)) / 85, 0, 1) * grown(FOREARM, 7)
    cut = as_float(polygon(FOREARM)) * (xx > 408) * (yy < 500)
    solid = np.maximum(np.maximum(core, ink), cut) * alpha
    out = over(rgb, (2, 4, 2), np.clip(ink - core - cut, 0, 1))
    shadow = as_float(polygon(HAND_SHADOW)) * 0.5 * (1 - solid)
    total = solid + shadow
    mix = (solid / np.maximum(total, 1e-6))[..., None]
    return out * mix + np.array([74.0, 108, 86]) * (1 - mix), total


def without_forearm(body, body_alpha):
    layer = Image.new("RGBA", (W * SS, H * SS), (194, 218, 126, 255))
    pen = ImageDraw.Draw(layer)

    def fill(points, color):
        pen.polygon([(x * SS, y * SS) for x, y in points], fill=color)

    fill(
        [(347, 500), (355, 520), (361, 545), (367, 572), (367, 600), (480, 600), (480, 470), (340, 470)],
        (146, 203, 103, 255),
    )  # fmt: skip
    fill(
        [(372, 480), (386, 502), (388, 530), (380, 560), (367, 574), (367, 598), (385, 590),
         (402, 576), (420, 566), (480, 566), (480, 470)],
        (95, 154, 100, 255),
    )  # fmt: skip
    fill([(434, 460), (437, 545), (484, 545), (484, 460)], (0, 0, 0, 0))
    pen.line(
        [(x * SS, y * SS) for x, y in ((430, 490), (432, 520), (434, 545))],
        fill=(2, 4, 2, 255),
        width=7 * SS,
    )
    cx, cy = ELBOW
    for radius, color in ((31, (2, 4, 2, 255)), (23.5, (146, 203, 103, 255))):
        box = [
            (cx - radius) * SS,
            (cy - radius) * SS,
            (cx + radius) * SS,
            (cy + radius) * SS,
        ]
        pen.ellipse(box, fill=color)
    under = np.asarray(
        layer.convert("RGBa").resize((W, H), Image.LANCZOS).convert("RGBA"), dtype=float
    )
    hole = np.maximum(grown(FOREARM, 9), grown(HAND_SHADOW, 7))
    hole *= np.clip(
        yy - np.interp(xx, [395, 408, 440, 470], [470, 478, 478, 482]), 0, 1
    )
    alpha_out = body_alpha * (1 - hole) + under[..., 3] / 255 * hole
    return over_layer(body, under[..., :3], hole), alpha_out


def over_layer(below, above, mask):
    return below * (1 - mask[..., None]) + above * mask[..., None]


chin = Image.new("L", (W * SS, H * SS), 0)
chin_line = [(146, 311), (155, 320), (164, 330), (174, 339), (182, 344)]
ImageDraw.Draw(chin).line(
    [(x * SS, y * SS) for x, y in chin_line], fill=255, width=7 * SS, joint="curve"
)
chin_ink = as_float(chin.resize((W, H), Image.LANCZOS))
arm_near = as_float(polygon(ARM).filter(ImageFilter.MaxFilter(7)))
chin_skin = as_float(polygon([*chin_line, (182, 326), (160, 314)]))
body_alpha = alpha * (1 - arm_mask) * (1 - tail_mask)
body = over(rgb, (137, 163, 106), chin_skin * arm_near)
body = over(body, (2, 4, 2), chin_ink)
body_alpha = np.maximum(body_alpha, np.maximum(chin_ink, chin_skin))
body_alpha *= (1 - near_hole) * (1 - far_hole)
save("body", *without_forearm(body, body_alpha))
save("forearm", *forearm_layer())

strip = as_float(polygon([(232, 396), (276, 396), (276, 500), (226, 500), (232, 480)]))
save("shoulder", rgb, alpha * strip)


PERCH = (120, 50, 900, 530)
PERCH_OUT = (572, 352)
CW, CH = 920, 560
INK = (2, 4, 2, 255)


def piece(rgb, alpha, dim=1.0):
    rgba = np.dstack([rgb * dim, np.clip(alpha, 0, 1) * 255])
    return Image.fromarray(rgba.round().astype(np.uint8), "RGBA")


def placed(img, dx=0, dy=0):
    canvas = Image.new("RGBA", (CW, CH))
    canvas.paste(img, (dx, dy))
    return canvas


def save_perch(name, canvas):
    rgba = np.asarray(canvas, dtype=float)
    save(f"perch-{name}", rgba[..., :3], rgba[..., 3] / 255, PERCH, PERCH_OUT)


def curve(points, closed=True):
    n = len(points)
    out = []
    for i in range(n if closed else n - 1):
        near = [i - 1, i, i + 1, i + 2]
        near = [k % n if closed else min(max(k, 0), n - 1) for k in near]
        p0, p1, p2, p3 = (np.array(points[k], dtype=float) for k in near)
        for t in np.linspace(0, 1, 24, endpoint=False):
            spot = 2 * p1 + (p2 - p0) * t + (2 * p0 - 5 * p1 + 4 * p2 - p3) * t**2
            out.append(tuple((spot + (3 * p1 - p0 - 3 * p2 + p3) * t**3) / 2 * SS))
    return out if closed else [*out, tuple(c * SS for c in points[-1])]


def stroke(pen, points, width, fill=INK):
    path = curve(points, closed=False)
    pen.line(path, fill=fill, width=round(width * SS), joint="curve")
    for x, y in (path[0], path[-1]):
        half = width * SS / 2
        pen.ellipse([x - half, y - half, x + half, y + half], fill=fill)


LEG = [
    (238, 604), (247, 612), (262, 636), (282, 655), (302, 668), (262, 694),
    (292, 740), (312, 760), (312, 775), (200, 790), (150, 775), (150, 745),
    (215, 735), (195, 680),
]  # fmt: skip
leg_alpha = alpha * as_float(polygon(LEG))
leg = piece(rgb, leg_alpha)
leg_far = piece(rgb, leg_alpha, dim=0.74)

BACK = [
    (330, 190), (400, 172), (470, 150), (545, 146), (620, 172), (680, 222), (712, 280),
]  # fmt: skip
TORSO = [*BACK, (712, 340), (684, 396), (600, 410), (510, 412), (420, 396), (330, 350)]
paint = Image.new("RGBA", (CW * SS, CH * SS))
pen = ImageDraw.Draw(paint)
ridge = curve(BACK, closed=False)
for k in range(30, len(ridge) - 10, 13):
    x, y = ridge[k]
    for size, fill in ((12, INK), (7, (112, 178, 100, 255))):
        half = size * SS
        pen.ellipse([x - half, y - half, x + half, y + half], fill=fill)
shape = curve(TORSO)
inside = Image.new("L", paint.size, 0)
ImageDraw.Draw(inside).polygon(shape, fill=255)
skin = Image.new("RGBA", paint.size, (146, 203, 103, 255))
pen = ImageDraw.Draw(skin)
pen.polygon(
    curve([(300, 330), (420, 352), (540, 362), (640, 340), (730, 290), (760, 460), (300, 460)]),
    fill=(96, 158, 99, 255),
)  # fmt: skip
pen.polygon(
    curve([(300, 356), (430, 376), (540, 384), (640, 372), (700, 350), (720, 470), (300, 470)]),
    fill=(190, 218, 124, 255),
)  # fmt: skip
stroke(pen, [(440, 172), (520, 160), (600, 176), (668, 224)], 7, (196, 225, 128, 255))
for x, top, bottom, half in (
    (478, 186, 318, 17),
    (548, 180, 336, 19),
    (618, 200, 326, 17),
):
    band = [(x - half, top), (x + half, top + 6), (x + half * 0.7, (top + bottom) / 2),
            (x + half, bottom - 14), (x, bottom), (x - half, bottom - 18),
            (x - half * 0.6, (top + bottom) / 2)]  # fmt: skip
    pen.polygon(curve(band), fill=(104, 170, 101, 255))
for x, y, size in (
    (445, 226, 9), (512, 214, 7), (514, 262, 10), (584, 232, 8), (588, 284, 6),
    (446, 290, 6), (652, 262, 9), (480, 340, 5), (660, 308, 6), (560, 350, 5),
):  # fmt: skip
    box = [
        (x - size) * SS,
        (y - size * 1.1) * SS,
        (x + size) * SS,
        (y + size * 1.1) * SS,
    ]
    pen.ellipse(
        box, fill=(124, 190, 104, 255), outline=(30, 84, 44, 255), width=int(1.8 * SS)
    )
for line in (
    [(470, 398), (490, 388), (506, 372)],
    [(520, 402), (540, 390), (554, 374)],
    [(570, 400), (588, 388), (600, 372)],
):
    stroke(pen, line, 2.2)
stroke(pen, [(400, 350), (412, 316), (440, 300), (470, 310)], 3)
stroke(pen, [(618, 372), (622, 330), (648, 300), (682, 302)], 3)
paint.paste(skin, (0, 0), inside)
ImageDraw.Draw(paint).line(
    [*shape, shape[0], shape[1]], fill=INK, width=9 * SS, joint="curve"
)
torso = paint.convert("RGBa").resize((CW, CH), Image.LANCZOS).convert("RGBA")

beast = Image.new("RGBA", (CW, CH))
for img, dx, dy in (
    (leg_far, 92, -280),
    (leg_far, 278, -280),
    (leg, 165, -266),
    (leg, 358, -266),
):
    beast.alpha_composite(placed(img, dx, dy))
beast.alpha_composite(torso)
save_perch("body", beast)
save_perch("tail", placed(piece(tail_rgb, tail_alpha), 235, -365))

JAW = [
    (144, 308), (155, 320), (174, 338), (205, 350), (245, 358), (285, 364),
    (320, 365), (350, 360), (374, 350), (392, 336),
]  # fmt: skip
jaw_path = [(x / SS, y / SS) for x, y in curve(JAW, closed=False)]
head_alpha = body_alpha * as_float(
    polygon([*jaw_path, (440, 300), (440, 40), (110, 40), (110, 300)])
)
jaw = Image.new("RGBA", (CW * SS, CH * SS))
stroke(ImageDraw.Draw(jaw), JAW, 8)
head = placed(piece(body, head_alpha))
head.alpha_composite(
    jaw.convert("RGBa").resize((CW, CH), Image.LANCZOS).convert("RGBA")
)
save_perch("head", head)
for name, layer in {"eyes": (eyes, eyes_mask), **pupils, **lids}.items():
    save_perch(name, placed(piece(*layer)))
