# B3731 redraw / update-region owner plan

Owner: `ipc::win32_window::WindowManager` — `dirty` (per-HWND `PaintDamage` = update region + PAINT_ERASE/NONCLIENT/DELAYED_ERASE/INTERNAL) and `painting` (active BeginPaint session). QS_PAINT derives from `thread_has_pending_paint` (reference: paint count). Every mutation enters `redraw_damage` (one window, reference `redraw_window` body) or `redraw_tree` (child descent).

## 1 Module map

| Status | Module | Reference role | Keep/merge/delete |
|---|---|---|---|
| keep | ipc `paint_damage/state.rs` `PaintDamage::apply` | `redraw_window` INVALIDATE/VALIDATE/INTERNALPAINT body | keep (owner) |
| keep | ipc `paint_damage/owner.rs` `redraw_damage`, `begin_paint`, `end_paint`, `take_erase_damage` | `redraw_window` + crop, `get_update_region` flags, BeginPaint validation | keep (owner) |
| keep | ipc `paint_damage/tree.rs` `redraw_tree` | `redraw_window` child recursion (NOCHILDREN/ALLCHILDREN/CLIPCHILDREN/MINIMIZE) | keep (owner) |
| keep | ipc `paint_damage/visible.rs` `visible_paint_rect` | `get_window_visible_rect` / `crop_region_to_win_rect` | keep |
| keep | ipc `paint_damage/parents.rs` | `validate_parents` | keep |
| keep | ipc `paint_damage/readiness.rs` | `find_child_to_repaint`, peek WM_PAINT | keep |
| keep | ipc `paint_damage/status.rs` | `inc_window_paint_count` -> QS_PAINT | keep |
| keep | ipc `paint_damage/update.rs` | GetUpdateRgn/GetUpdateRect read | keep |
| keep | ipc `redraw.rs` `next_pending_paint/erase` | `update_now`/`erase_now` scan (`get_window_update_flags`) | keep |
| DONE | ipc `expose.rs` | `expose_window` + `set_window_pos` invalidation tail | rewritten: whole set_window_pos tail (expose, hide-validate, crop, frame/client change) |
| DONE | ipc `position/damage.rs` `position_damage` | (none: second owner — replaced the dirty entry directly, no child descent) | DELETED; superseded by expose.rs tail |
| DONE | ipc `position.rs` `repaint` gate + direct `dirty` writes | `set_window_pos` | merged into expose.rs tail |
| DONE | ipc `paint_damage/owner.rs` `invalidate` (RDW_INVALIDATE on one window, no erase, no children) | `NtUserInvalidateRect` -> RedrawWindow | now `redraw_tree` with INVALIDATE\|ERASE? (default child rules) |
| keep | ipc `state.rs` `destroy` hide+expose | destroy -> hide exposes parent | keep, uses expose tail |
| keep | ipc `compositor_queue.rs` display configure/damage | X11 driver expose -> RedrawWindow | keep (redraw_tree) |
| keep | ipc `paint_session.rs` | BeginPaint session record | keep |
| keep | syscalls `redraw/*` | NtUserRedrawWindow + erase_now/update_now | keep (calls redraw_tree) |
| keep | syscalls `update_region/*` | NtUserGetUpdateRgn/ValidateRgn/InvalidateRgn | keep |
| keep | syscalls `paint.rs`, `paintlease.rs`, `paint_prepare/*`, `paint_callbacks/*`, `paint_cleanup.rs`, `default_paint.rs`, `erase_background.rs` | BeginPaint/EndPaint send_ncpaint/send_erase, default WM_PAINT/ERASEBKGND | keep (consume owner) |
| DONE | syscalls `scroll/dc_live.rs::invalidate` (`redraw_damage` on one window) | ScrollWindowEx -> RedrawWindow (ALLCHILDREN when SCROLLCHILDREN) | via `redraw_tree` |
| DONE | syscalls `dispatch.rs` native Invalidate, `menu_raw` popups | InvalidateRect | via owner `invalidate_rect` (KI-0610) |
| keep | syscalls `position/*`, `show_window/*`, `destroy.rs` | NtUserSetWindowPos/ShowWindow/DestroyWindow | commit through `apply_position_preserving` |

## 2 Second owners found

| Status | Divergence | Consequence |
|---|---|---|
| DONE | `position_damage` replaced the window's dirty entry; no child descent | parent resize/frame change erased children's pixels in the shared top-level backing, children never repainted |
| DONE | hide kept pending damage (reference validates window + children) | hidden window holds QS_PAINT with no WM_PAINT candidate |
| DONE | move/resize never cropped own/children update regions | stale coverage outside new rect |
| DONE | `invalidate()` single-window, no erase, no children | native InvalidateWindow / menu popups / scroll skip children |

## 3 Tests

ipc `tests/redraw_owner.rs`: dialog-over-dialog move/hide/destroy, z-order, CLIPCHILDREN, BeginPaint/EndPaint/GetUpdateRgn, owned popup close, frame-change child repaint, hide validate.

## 4 Result

| Status | Item | Branch |
|---|---|---|
| DONE | owner tail `expose.rs::position_redraw` (4afad136f, 29dcf904c) | B3731 |
| DONE | KI-0610 erase+descent, KI-1153/KI-1182 paint_prepare 48/48 | B3731 |
| OPEN | KI-1193 NULL-hwnd native invalidate, KI-1194 transparent clip, KI-1195 scroll pending region, KI-1196 top-level exposure at display | — |
