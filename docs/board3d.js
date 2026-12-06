// The Pro board, turning slowly. The model is KiCad's own 3D export of the
// board, tidied in Blender (models/convert-board.py).
//
// Loaded only when the viewer scrolls into view: three.js and the model are
// about 4 MB together, and most visitors arrive on a phone from the sticker.
import * as THREE from 'three';
import { GLTFLoader } from 'three/addons/loaders/GLTFLoader.js';

const box = document.getElementById('board3d');
const canvas = box.querySelector('canvas');
const button = document.getElementById('board3dToggle');
const still = window.matchMedia('(prefers-reduced-motion: reduce)');

let renderer;
try {
  renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
} catch (e) {
  box.classList.add('failed');
}

if (renderer) {
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(30, 1, 1, 1000);
  camera.position.set(0, 0, 118);

  // No environment map, so the metal gets its shine from three plain lights.
  scene.add(new THREE.HemisphereLight(0xffffff, 0x6b7080, 0.9));
  const key = new THREE.DirectionalLight(0xffffff, 1.7);
  key.position.set(40, 60, 90);
  scene.add(key);
  const back = new THREE.DirectionalLight(0xffffff, 1.3);
  back.position.set(-40, -30, -90);
  scene.add(back);

  // `turn` spins about the long axis of the stick; `tilt` leans it so the
  // parts catch the light.
  const tilt = new THREE.Group();
  const turn = new THREE.Group();
  tilt.rotation.set(-0.35, 0, 0.28);
  tilt.add(turn);
  scene.add(tilt);

  let spinning = !still.matches;
  let dragging = false;
  let lastX = 0;
  let lastTime = 0;
  let visible = true;
  let loaded = false;

  function size() {
    const w = box.clientWidth, h = box.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }

  function label() {
    button.textContent = spinning ? 'Stop turning' : 'Turn';
    button.setAttribute('aria-pressed', spinning ? 'false' : 'true');
  }

  function frame(time) {
    requestAnimationFrame(frame);
    const dt = Math.min((time - lastTime) / 1000, 0.1);
    lastTime = time;
    if (!visible || !loaded) return;
    if (spinning && !dragging) turn.rotation.y += dt * 0.45;   // about 14 seconds a turn
    renderer.render(scene, camera);
  }

  new GLTFLoader().load('models/hidhop-pro-board.glb', function (gltf) {
    const model = gltf.scene;
    // Fully metallic surfaces show only what they reflect, and with plain
    // lights that is near black: the gold contacts came out brown. Partly
    // metallic keeps their own colour while they still catch the light.
    model.traverse(function (o) {
      if (o.isMesh && o.material && o.material.metalness > 0.5) {
        o.material.metalness = 0.35;
        o.material.roughness = Math.min(o.material.roughness, 0.45);
      }
    });
    const centre = new THREE.Box3().setFromObject(model).getCenter(new THREE.Vector3());
    model.position.sub(centre);
    // The export lies flat; stand it up with the plug at the top.
    const stand = new THREE.Group();
    stand.rotation.x = Math.PI / 2;
    stand.add(model);
    turn.add(stand);
    loaded = true;
    box.classList.add('ready');
  }, undefined, function () { box.classList.add('failed'); });

  button.addEventListener('click', function () { spinning = !spinning; label(); });
  canvas.addEventListener('pointerdown', function (e) {
    dragging = true; lastX = e.clientX; canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener('pointermove', function (e) {
    if (!dragging) return;
    turn.rotation.y += (e.clientX - lastX) * 0.012;
    lastX = e.clientX;
  });
  ['pointerup', 'pointercancel'].forEach(function (name) {
    canvas.addEventListener(name, function () { dragging = false; });
  });
  canvas.addEventListener('keydown', function (e) {
    if (e.key === 'ArrowLeft') turn.rotation.y -= 0.2;
    if (e.key === 'ArrowRight') turn.rotation.y += 0.2;
  });

  new IntersectionObserver(function (entries) { visible = entries[0].isIntersecting; }).observe(box);
  new ResizeObserver(size).observe(box);
  size();
  label();
  requestAnimationFrame(frame);
}
