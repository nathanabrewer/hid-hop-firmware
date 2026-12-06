# Turns KiCad's GLB export of the board into a small web model:
# sensible materials for a renderer with no environment map, one mesh per
# material, centred, in millimetres.
import bpy, sys
src, dst = sys.argv[-2], sys.argv[-1]
bpy.ops.wm.read_factory_settings(use_empty=True)
bpy.ops.import_scene.gltf(filepath=src)

def near(c, t, tol=0.06): return all(abs(a-b) < tol for a, b in zip(c[:3], t))

for m in bpy.data.materials:
    b = m.node_tree.nodes.get("Principled BSDF")
    if not b: continue
    c = list(b.inputs["Base Color"].default_value); a = b.inputs["Alpha"].default_value
    metal, rough = 0.0, 0.6
    if near(c, (0.08, 0.2, 0.14)):                  # solder mask: classic green
        c = [0.02, 0.33, 0.12, 1]; a = 0.86; rough = 0.35
    elif near(c, (0.42, 0.45, 0.29)):               # board body (FR4 edge)
        c = [0.30, 0.36, 0.16, 1]; rough = 0.8
    elif near(c, (0.7, 0.61, 0.0)):                 # copper under gold finish
        c = [0.83, 0.62, 0.22, 1]; metal, rough = 0.9, 0.35
    elif near(c, (1, 1, 1)) and a < 1:              # silkscreen
        a = 1.0; rough = 0.9
    elif near(c, (0.5, 0.5, 0.5)):                  # pads / holes plating
        c = [0.80, 0.66, 0.30, 1]; metal, rough = 0.9, 0.35
    elif max(c[:3]) > 0.55 and abs(c[0]-c[2]) < 0.25:   # tinned leads, cans
        metal, rough = 0.85, 0.4
    elif near(c, (0.71, 0.5, 0.21)):                # gold contacts on parts
        metal, rough = 0.9, 0.35
    else:                                           # plastic and ceramic bodies
        metal, rough = 0.0, 0.55
    b.inputs["Base Color"].default_value = c
    b.inputs["Alpha"].default_value = a
    b.inputs["Metallic"].default_value = metal
    b.inputs["Roughness"].default_value = rough
    m.blend_method = 'BLEND' if a < 1 else 'OPAQUE'

meshes = [o for o in bpy.data.objects if o.type == 'MESH']
for o in bpy.data.objects: o.select_set(o.type == 'MESH')
bpy.context.view_layer.objects.active = meshes[0]
bpy.ops.object.parent_clear(type='CLEAR_KEEP_TRANSFORM')
bpy.ops.object.join()
o = bpy.context.view_layer.objects.active
o.name = "hidhop-pro-board"
bpy.ops.object.origin_set(type='ORIGIN_GEOMETRY', center='BOUNDS')
o.location = (0, 0, 0)
o.scale = tuple(s * 1000 for s in o.scale)          # metres to millimetres
bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
bpy.ops.object.mode_set(mode='EDIT'); bpy.ops.mesh.select_all(action='SELECT')
bpy.ops.mesh.remove_doubles(threshold=0.0005); bpy.ops.object.mode_set(mode='OBJECT')
for x in [x for x in bpy.data.objects if x != o]: bpy.data.objects.remove(x)
print("DIM", [round(d, 2) for d in o.dimensions], "TRIS", sum(len(p.vertices)-2 for p in o.data.polygons))
bpy.ops.export_scene.gltf(filepath=dst, export_format='GLB', export_apply=True, export_yup=True,
                          export_texcoords=False, export_tangents=False, export_cameras=False, export_lights=False)
