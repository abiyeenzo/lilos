// Le premier Mio de mémoire de LilOS en 3D, en WebGL2 sans bibliothèque.
// Une case = une page de 4 Kio. Les données viennent de memoire.js (noyau compilé).
(function () {
  "use strict";

  var MEM = window.LILOS_MEMOIRE;
  var voyage = document.getElementById("voyage");
  var canvas = document.getElementById("scene");
  if (!voyage || !canvas || !MEM) return;

  var gl = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "low-power" });
  if (!gl) { voyage.classList.add("sans-3d"); return; }

  var PIXEL = 2;                       // un pixel de rendu = 2 pixels CSS
  var N = 16, PAGES = 256;
  var infos = document.getElementById("scene-infos");
  var pauseBtn = document.getElementById("scene-pause");
  var etapes = Array.prototype.slice.call(voyage.querySelectorAll(".etape"));
  var etroit = window.matchMedia("(max-width: 860px) and (max-aspect-ratio: 5/4)");
  var calme = window.matchMedia("(prefers-reduced-motion: reduce)");

  // ------------------------------------------------------------- palette VGA
  // Chaque teinte existe en clair et en foncé : le tramage passe de l'une à l'autre.
  function c(h) { return [(h >> 16 & 255) / 255, (h >> 8 & 255) / 255, (h & 255) / 255]; }
  var BLEU = [c(0x5555FF), c(0x0000AA)], CYAN = [c(0x55FFFF), c(0x00AAAA)];
  var BLANC = [c(0xFFFFFF), c(0xAAAAAA)], JAUNE = [c(0xFFFF55), c(0xAA5500)];
  var ROUGE = [c(0xFF5555), c(0xAA0000)], VERT = [c(0x55FF55), c(0x00AA00)];
  var GRIS = [c(0xAAAAAA), c(0x555555)];

  var DROITS = {
    f: [BLEU, "mémoire libre", "lecture, écriture, jamais exécutée"],
    b: [BLANC, "secteur de démarrage", "512 octets chargés par le BIOS en 0x7C00"],
    t: [CYAN, "code du noyau", "lecture et exécution, jamais modifiable"],
    r: [BLANC, "constantes du noyau", "lecture seule"],
    d: [JAUNE, "données du noyau", "lecture, écriture, jamais exécutées"],
    s: [JAUNE, "variables du noyau", "lecture, écriture, jamais exécutées"],
    p: [JAUNE, "pile du noyau", "lecture, écriture, jamais exécutée"],
    g: [ROUGE, "page interdite", "non mappée : y toucher arrête le fautif"],
    v: [VERT, "écran texte VGA", "ce qui est écrit ici s'affiche"],
    m: [GRIS, "matériel et BIOS", "zone réservée du PC"]
  };

  // ---------------------------------------------------------------- shaders
  var VS = "#version 300 es\n" +
    "layout(location=0) in vec3 p; layout(location=1) in vec3 n; layout(location=2) in vec2 u;" +
    "layout(location=3) in vec3 io; layout(location=4) in vec3 is;" +
    "layout(location=5) in vec3 ca; layout(location=6) in vec3 cb;" +
    "uniform mat4 m; out vec3 A; out vec3 B; out float S; out vec2 U;" +
    "void main(){ vec3 w = io + p*is; gl_Position = m*vec4(w,1.);" +
    "S = n.y>.5 ? 1.15-.25*p.x : (abs(n.x)>.5 ? .5 : .12); S -= (1.-p.y)*.18; A=ca; B=cb; U=u; }";
  var FS = "#version 300 es\nprecision mediump float;" +
    "in vec3 A; in vec3 B; in float S; in vec2 U; out vec4 o;" +
    "const float D[16]=float[16](0.,8.,2.,10.,12.,4.,14.,6.,3.,11.,1.,9.,15.,7.,13.,5.);" +
    "void main(){ ivec2 q=ivec2(gl_FragCoord.xy)&3; float t=(D[q.y*4+q.x]+.5)/16.;" +
    "o=vec4(S>t?A:B,1.); }";

  function shader(type, src) {
    var s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    return s;
  }
  var prog = gl.createProgram();
  gl.attachShader(prog, shader(gl.VERTEX_SHADER, VS));
  gl.attachShader(prog, shader(gl.FRAGMENT_SHADER, FS));
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { voyage.classList.add("sans-3d"); return; }
  gl.useProgram(prog);
  var uM = gl.getUniformLocation(prog, "m");

  // Cube unité, base en y = 0
  var cube = [];
  [[0, 1], [0, -1], [1, 1], [1, -1], [2, 1], [2, -1]].forEach(function (f) {
    var a = f[0], s = f[1], b = (a + 1) % 3, d = (a + 2) % 3;
    var q = s > 0 ? [[0, 0], [1, 0], [1, 1], [0, 0], [1, 1], [0, 1]] : [[0, 0], [1, 1], [1, 0], [0, 0], [0, 1], [1, 1]];
    q.forEach(function (uv) {
      var v = [0, 0, 0], n = [0, 0, 0];
      v[a] = s > 0 ? 1 : 0; v[b] = uv[0]; v[d] = uv[1]; n[a] = s;
      cube.push(v[0] - 0.5, v[1], v[2] - 0.5, n[0], n[1], n[2], uv[0], uv[1]);
    });
  });
  var MAX = 640, STRIDE = 12;
  var inst = new Float32Array(MAX * STRIDE), count = 0;
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(cube), gl.STATIC_DRAW);
  [[0, 3, 0], [1, 3, 12], [2, 2, 24]].forEach(function (a) {
    gl.enableVertexAttribArray(a[0]);
    gl.vertexAttribPointer(a[0], a[1], gl.FLOAT, false, 32, a[2]);
  });
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, inst.byteLength, gl.DYNAMIC_DRAW);
  [3, 4, 5, 6].forEach(function (loc, i) {
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 3, gl.FLOAT, false, STRIDE * 4, i * 12);
    gl.vertexAttribDivisor(loc, 1);
  });
  gl.enable(gl.DEPTH_TEST);
  gl.enable(gl.CULL_FACE);
  gl.clearColor(0, 0, 0xAA / 255, 1);

  function box(x, y, z, w, h, d, col) {
    if (count >= MAX || w <= 0.01 || h <= 0.001) return;
    inst.set([x, y, z, w, h, d, col[0][0], col[0][1], col[0][2], col[1][0], col[1][1], col[1][2]], count++ * STRIDE);
  }

  // ----------------------------------------------------------------- outils
  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
  function lisse(a, b, v) { v = clamp((v - a) / (b - a), 0, 1); return v * v * (3 - 2 * v); }
  function mix(a, b, t) { return a + (b - a) * t; }
  function px(i) { return (i % N) - 7.5; }
  function pz(i) { return 7.5 - Math.floor(i / N); }     // adresse 0 devant, à gauche

  function mul(a, b) {
    var o = new Float32Array(16);
    for (var i = 0; i < 4; i++) for (var j = 0; j < 4; j++) {
      var s = 0;
      for (var k = 0; k < 4; k++) s += a[k * 4 + j] * b[i * 4 + k];
      o[i * 4 + j] = s;
    }
    return o;
  }
  function sub(a, b) { return [a[0] - b[0], a[1] - b[1], a[2] - b[2]]; }
  function dot(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
  function cross(a, b) { return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]; }
  function unit(a) { var l = Math.sqrt(dot(a, a)); return [a[0] / l, a[1] / l, a[2] / l]; }

  // ------------------------------------------------------------------ scène
  var KERNEL = /[trds]/;
  function hauteur(i) {
    var k = MEM.pages[i];
    if (k === "t" || k === "r" || k === "d") return 0.7 + MEM.remplissage[i] / 100 * 2.6;
    return { s: 0.7, p: 0.9, g: 0.12, v: 1.8, m: 0.3, b: 1.2, f: 0.16 }[k];
  }

  // yaw, pitch, distance, cible (x, y, z)
  var VUES = [
    [-0.55, 0.60, 27, 0, 0.6, 0.5],
    [-0.30, 0.62, 27, -0.5, 0.4, 1],
    [-0.62, 0.55, 26, 0, 0.8, 1.5],
    [-0.30, 0.95, 28, 0, 0, 0],
    [-0.62, 0.34, 33, 0, 3.6, 0]
  ];

  var tops = new Float32Array(PAGES);     // pour le survol
  var survol = -1, tourne = 0, incline = 0;

  function construire(p, t, arrivee) {
    count = 0;
    var boot = lisse(0.15, 0.85, p) * (1 - lisse(1.15, 1.9, p));     // étape 1 : seul le secteur existe
    var blanc = lisse(0.5, 1, p) * (1 - lisse(2.2, 2.8, p));          // avant le paging : aucun droit
    var ring = lisse(3.2, 3.85, p); // plateau du processus
    var attaque = lisse(3.6, 4, p);
    var phase = calme.matches ? 1.5 : (t % 6);                        // cycle de l'attaque, en secondes
    var impact = attaque > 0.9 && phase > 1.3 && phase < 2.6;

    for (var i = 0; i < PAGES; i++) {
      var k = MEM.pages[i], h = hauteur(i), col = DROITS[k][0];
      var x = px(i), z = pz(i), y = 0, w = 0.86;
      if (blanc > 0.02) {
        var seuil = clamp(blanc * 1.5 - (i / PAGES) * 0.5, 0, 1);
        if (seuil > 0.5) {
          col = KERNEL.test(k) ? BLANC : k === "b" ? JAUNE : k === "m" || k === "v" ? GRIS : BLEU;
          if (k === "g" || k === "p") h = 0.16;
        }
      }
      if (KERNEL.test(k)) {                                           // le noyau arrive page par page
        var a = 1 - clamp(boot * 1.8 - (1 - (i - 16) / 61) * 0.8, 0, 1);
        y = (1 - a) * (7 + (i % 5));
        x -= (1 - a) * 9;
        if (a < 0.02) { box(px(i), 0, z, w, 0.16, w, BLEU); tops[i] = 0.16; continue; }
        w *= mix(0.4, 1, a);
      } else if (k !== "b") {
        h = mix(h, Math.min(h, 0.16), boot);
      } else {
        h = mix(h, 2.6, boot);
      }
      if (arrivee < 1) {                                              // assemblage au chargement
        var e = lisse(i / PAGES * 0.7, i / PAGES * 0.7 + 0.3, arrivee);
        h *= e; y += (1 - e) * 5;
      }
      if (i === survol) { h += 0.5; col = [BLANC[0], col[0]]; }
      if (impact && i === 16) col = phase % 0.3 < 0.15 || calme.matches ? ROUGE : BLANC;
      tops[i] = y + h;
      box(x, y, z, w, h, w, col);
    }

    if (ring > 0.01) {
      var haut = mix(15, 7.2, ring);
      var mort = attaque > 0.9 ? lisse(1.4, 2.8, phase) * (1 - lisse(4.6, 5.4, phase)) : 0;
      var cote = 17 * ring;                                           // cadre de l'espace du processus
      box(0, haut - 0.1, -cote / 2, cote, 0.12, 0.16, CYAN);
      box(0, haut - 0.1, cote / 2, cote, 0.12, 0.16, CYAN);
      box(-cote / 2, haut - 0.1, 0, 0.16, 0.12, cote, CYAN);
      box(cote / 2, haut - 0.1, 0, 0.16, 0.12, cote, CYAN);
      for (var j = 0; j < PAGES; j++) {
        var code = j === 0, pile = j >= 240;
        if (!code && !pile) {
          continue;
        }
        var chute = mort * mort * (6 + (j * 7 % 5));
        var taille = 0.86 * ring * (1 - lisse(0.6, 1, mort));
        box(px(j), haut - chute, pz(j), taille, code ? 1.1 : 0.5, taille, mort > 0.01 || impact ? ROUGE : code ? CYAN : JAUNE);
      }
      if (attaque > 0.9 && phase < 2.2) {                             // la lecture interdite, 0x10000 = page 16
        var av = calme.matches ? 1 : clamp((phase - 0.3) / 1, 0, 1);
        for (var s = 0; s <= 14 * av; s++) {
          var q = s / 14;
          box(mix(px(0), px(16), q), mix(haut, tops[16], q), mix(pz(0), pz(16), q), 0.2, 0.28, 0.2, ROUGE);
        }
      }
    }
  }

  // ----------------------------------------------------------------- caméra
  var cam = null, focale = 1, decalX = 0, decalY = 0, aspect = 1;
  function camera(p, t) {
    var i = clamp(Math.floor(p), 0, 3), f = lisse(0.12, 0.88, p - i);
    var v = VUES[i].map(function (a, n) { return mix(a, VUES[i + 1][n], f); });
    var yaw = v[0] + tourne + (calme.matches ? 0 : Math.sin(t * 0.22) * 0.16);
    var pitch = clamp(v[1] + incline, 0.12, 1.45);
    var dist = v[2] * (aspect < 1 ? 1.62 : aspect < 1.5 ? 1.15 : 1);
    var cible = [v[3], v[4], v[5]];
    var oeil = [
      cible[0] + dist * Math.cos(pitch) * Math.sin(yaw),
      cible[1] + dist * Math.sin(pitch),
      cible[2] + dist * Math.cos(pitch) * Math.cos(yaw)
    ];
    var z = unit(sub(oeil, cible)), x = unit(cross([0, 1, 0], z)), y = cross(z, x);
    var vue = new Float32Array([x[0], y[0], z[0], 0, x[1], y[1], z[1], 0, x[2], y[2], z[2], 0,
      -dot(x, oeil), -dot(y, oeil), -dot(z, oeil), 1]);
    var near = 1, far = 120;
    var proj = new Float32Array([focale / aspect, 0, 0, 0, 0, focale, 0, 0,
      -decalX, -decalY, (far + near) / (near - far), -1, 0, 0, 2 * far * near / (near - far), 0]);
    cam = { oeil: oeil, x: x, y: y, z: z };
    gl.uniformMatrix4fv(uM, false, mul(proj, vue));
  }

  function viser(cx, cy) {                                            // rayon contre les 256 pages
    var r = canvas.getBoundingClientRect();
    var nx = ((cx - r.left) / r.width * 2 - 1 - decalX) * aspect / focale;
    var ny = (1 - (cy - r.top) / r.height * 2 - decalY) / focale;
    var d = [0, 1, 2].map(function (a) { return cam.x[a] * nx + cam.y[a] * ny - cam.z[a]; });
    var best = -1, bt = 1e9;
    for (var i = 0; i < PAGES; i++) {
      var lo = [px(i) - 0.5, 0, pz(i) - 0.5], hi = [px(i) + 0.5, Math.max(tops[i], 0.16), pz(i) + 0.5];
      var t0 = 0, t1 = 1e9;
      for (var a = 0; a < 3; a++) {
        var u = (lo[a] - cam.oeil[a]) / d[a], v = (hi[a] - cam.oeil[a]) / d[a];
        t0 = Math.max(t0, Math.min(u, v)); t1 = Math.min(t1, Math.max(u, v));
      }
      if (t0 <= t1 && t0 < bt) { bt = t0; best = i; }
    }
    return best;
  }

  // ------------------------------------------------------------ interaction
  var AIDE = infos.textContent;
  function ligne(cls, texte) {
    var e = document.createElement("span");
    e.className = cls;
    e.textContent = texte;
    infos.appendChild(e);
  }
  function choisir(i) {
    if (i === survol) return;
    survol = i;
    infos.textContent = "";
    if (i < 0) { infos.textContent = AIDE; }
    else {
      var d = DROITS[MEM.pages[i]];
      ligne("adresse", "0x" + ("0000000" + (i * 4096).toString(16).toUpperCase()).slice(-8));
      ligne("nom", d[1]);
      ligne("droits", d[2]);
      if (MEM.noms[i]) ligne("symboles", MEM.noms[i].join(", "));
    }
    redessiner();
  }

  var prise = null;
  canvas.addEventListener("pointerdown", function (e) {
    prise = { x: e.clientX, y: e.clientY, t: tourne, i: incline };
    canvas.setPointerCapture(e.pointerId);
    choisir(viser(e.clientX, e.clientY));
  });
  canvas.addEventListener("pointermove", function (e) {
    if (prise) {
      tourne = prise.t - (e.clientX - prise.x) * 0.006;
      if (e.pointerType === "mouse") incline = clamp(prise.i + (e.clientY - prise.y) * 0.004, -0.6, 0.8);
      redessiner();
    } else if (cam) choisir(viser(e.clientX, e.clientY));
  });
  ["pointerup", "pointercancel"].forEach(function (n) {
    canvas.addEventListener(n, function () { prise = null; });
  });
  canvas.addEventListener("pointerleave", function () { if (!prise) choisir(-1); });

  // ----------------------------------------------------------------- boucle
  function progression() {
    var y = window.scrollY, p = 0;
    for (var i = 0; i < etapes.length - 1; i++) {
      var a = etapes[i].offsetTop, b = etapes[i + 1].offsetTop;
      if (y - voyage.offsetTop >= a) p = i + clamp((y - voyage.offsetTop - a) / (b - a), 0, 1);
    }
    return calme.matches ? Math.round(p) : p;
  }

  function taille() {
    var w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(w / PIXEL));
    canvas.height = Math.max(1, Math.round(h / PIXEL));
    aspect = w / h;
    var large = !etroit.matches;
    focale = large ? 1.75 : 1.9;
    decalX = large ? 0.36 : 0;
    decalY = large ? -0.04 : 0.5;
    gl.viewport(0, 0, canvas.width, canvas.height);
    redessiner();
  }

  var visible = true, pause = false, id = 0, horloge = 0, avant = 0;
  function image(ts) {
    id = 0;
    var dt = avant ? Math.min((ts - avant) / 1000, 0.25) : 0;
    avant = ts;
    if (!pause) horloge += dt;
    var p = progression();
    construire(p, horloge, calme.matches || pause ? 1 : clamp(horloge / 2.4, 0, 1));
    camera(p, horloge);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, inst.subarray(0, count * STRIDE));
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 36, count);
    if (visible && !pause && !calme.matches) redessiner();
  }
  function redessiner() { if (!id && visible) id = requestAnimationFrame(image); }

  pauseBtn.addEventListener("click", function () {
    pause = !pause;
    avant = 0;
    pauseBtn.textContent = pause ? "Reprendre l'animation" : "Arrêter l'animation";
    redessiner();
  });
  if (calme.matches) pauseBtn.hidden = true;
  calme.addEventListener("change", function () { pauseBtn.hidden = calme.matches; redessiner(); });

  new IntersectionObserver(function (e) {
    visible = e[0].isIntersecting;
    avant = 0;
    redessiner();
  }).observe(voyage);
  window.addEventListener("scroll", redessiner, { passive: true });
  canvas.addEventListener("webglcontextlost", function () { voyage.classList.add("sans-3d"); visible = false; });
  new ResizeObserver(taille).observe(canvas);
  taille();
})();
