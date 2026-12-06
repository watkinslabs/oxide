use libc::{c_char, c_int, c_uint, c_void};

#[repr(C)] pub struct Connection { _private: [u8; 0] }
#[repr(C)] pub struct Setup { _private: [u8; 0] }
pub type Window = u32;
pub type Atom = u32;
pub type Gcontext = u32;
pub type Visualid = u32;
#[repr(C)] pub struct XkbContext { _private: [u8; 0] }
#[repr(C)] pub struct XkbKeymap { _private: [u8; 0] }
#[repr(C)] pub struct XkbState { _private: [u8; 0] }
#[repr(C)] pub struct XkbComposeTable { _private: [u8; 0] }
#[repr(C)] pub struct XkbComposeState { _private: [u8; 0] }

#[repr(C)]
pub struct Screen { pub root: Window, pub default_colormap: u32, pub white_pixel: u32, pub black_pixel: u32, pub current_input_masks: u32, pub width_in_pixels: u16, pub height_in_pixels: u16, pub width_in_millimeters: u16, pub height_in_millimeters: u16, pub min_installed_maps: u16, pub max_installed_maps: u16, pub root_visual: Visualid, pub backing_stores: u8, pub save_unders: u8, pub root_depth: u8, pub allowed_depths: u8 }

#[repr(C)] pub struct ScreenIterator { pub data: *mut Screen, pub rem: c_int, pub index: c_int }
#[repr(C)] pub struct InternAtomCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetPropertyCookie { pub sequence: c_uint }
#[repr(C)] pub struct InternAtomReply { pub response_type: u8, pub pad0: u8, pub sequence: u16, pub length: u32, pub atom: Atom }
#[repr(C)] pub struct GetPropertyReply { pub response_type: u8, pub format: u8, pub sequence: u16, pub length: u32, pub type_: Atom, pub bytes_after: u32, pub value_len: u32, pub pad0: [u8; 12] }

#[repr(C)] pub struct GenericEvent { pub response_type: u8, pub pad0: u8, pub sequence: u16, pub pad: [u8; 28], pub full_sequence: u32 }
#[repr(C)] pub struct GetImageCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetImageReply { pub response_type: u8, pub depth: u8, pub sequence: u16, pub length: u32, pub visual: Visualid, pub pad0: [u8; 20] }
#[repr(C)] pub struct VoidCookie { pub sequence: c_uint }
#[repr(C)] pub struct QueryTreeCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetWindowAttributesCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetWindowAttributesReply { pub response_type: u8, pub backing_store: u8, pub sequence: u16, pub length: u32, pub visual: Visualid, pub class: u16, pub bit_gravity: u8, pub win_gravity: u8, pub backing_planes: u32, pub backing_pixel: u32, pub save_under: u8, pub map_is_installed: u8, pub map_state: u8, pub override_redirect: u8, pub colormap: u32, pub all_event_masks: u32, pub your_event_mask: u32, pub do_not_propagate_mask: u16, pub pad0: [u8; 2] }
#[repr(C)] pub struct QueryTreeReply { pub response_type: u8, pub pad0: u8, pub sequence: u16, pub length: u32, pub root: Window, pub parent: Window, pub children_len: u16, pub pad1: [u8; 14] }
#[repr(C)] pub struct TranslateCoordinatesCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetGeometryCookie { pub sequence: c_uint }
#[repr(C)] pub struct GetGeometryReply { pub response_type: u8, pub depth: u8, pub sequence: u16, pub length: u32, pub root: Window, pub x: i16, pub y: i16, pub width: u16, pub height: u16, pub border_width: u16, pub pad0: [u8; 2] }
#[repr(C)] pub struct TranslateCoordinatesReply { pub response_type: u8, pub same_screen: u8, pub sequence: u16, pub length: u32, pub child: Window, pub dst_x: i16, pub dst_y: i16 }
#[repr(C)] pub struct GenericError { pub response_type: u8, pub error_code: u8, pub sequence: u16, pub resource_id: u32, pub minor_code: u16, pub major_code: u8, pub pad0: u8, pub pad: [u8; 20] }

pub const KEY_PRESS: u8 = 2; pub const KEY_RELEASE: u8 = 3; pub const BUTTON_PRESS: u8 = 4; pub const BUTTON_RELEASE: u8 = 5; pub const MOTION_NOTIFY: u8 = 6; pub const FOCUS_IN: u8 = 9; pub const FOCUS_OUT: u8 = 10; pub const EXPOSE: u8 = 12; pub const CONFIGURE_NOTIFY: u8 = 22; pub const PROPERTY_NOTIFY: u8 = 28; pub const CLIENT_MESSAGE: u8 = 33;
pub const PROP_MODE_REPLACE: u8 = 0; pub const ATOM_NONE: Atom = 0; pub const ATOM_ATOM: Atom = 4; pub const ATOM_CARDINAL: Atom = 6; pub const ATOM_WINDOW: Atom = 33;
/// Predefined property atoms the window-name convention uses.
pub const ATOM_STRING: Atom = 31; pub const ATOM_WM_ICON_NAME: Atom = 37; pub const ATOM_WM_NAME: Atom = 39;
pub const WINDOW_CLASS_INPUT_OUTPUT: u16 = 1; pub const IMAGE_FORMAT_Z_PIXMAP: u8 = 2;
pub const CW_BACK_PIXMAP: u32 = 1 << 0; pub const CW_BACK_PIXEL: u32 = 1 << 1; pub const CW_BORDER_PIXEL: u32 = 1 << 3; pub const CW_BIT_GRAVITY: u32 = 1 << 4; pub const CW_BACKING_STORE: u32 = 1 << 6; pub const CW_OVERRIDE_REDIRECT: u32 = 1 << 9; pub const CW_EVENT_MASK: u32 = 1 << 11;
pub const GRAVITY_NORTH_WEST: u32 = 1; pub const BACKING_STORE_NOT_USEFUL: u32 = 0;
/// Window drawing already carries the GUI owner's clip, including parent-DC control pixels.
pub const GC_SUBWINDOW_MODE: u32 = 1 << 15; pub const INCLUDE_INFERIORS: u32 = 1; pub const CLIP_BY_CHILDREN:u32=0;
pub const EVENT_KEY_PRESS: u32 = 1; pub const EVENT_KEY_RELEASE: u32 = 1 << 1; pub const EVENT_BUTTON_PRESS: u32 = 1 << 2; pub const EVENT_BUTTON_RELEASE: u32 = 1 << 3; pub const EVENT_POINTER_MOTION: u32 = 1 << 6; pub const EVENT_EXPOSURE: u32 = 1 << 15; pub const EVENT_STRUCTURE_NOTIFY: u32 = 1 << 17; pub const EVENT_FOCUS_CHANGE: u32 = 1 << 21; pub const EVENT_PROPERTY_CHANGE: u32 = 1 << 22;
/// Focus-change `detail` and `mode` values. A pointer-boundary focus event is
/// not a focus change, and a grab's focus event describes the grab, not the
/// window that owns the keyboard afterwards.
pub const NOTIFY_POINTER: u8 = 5; pub const NOTIFY_GRAB: u8 = 1; pub const NOTIFY_UNGRAB: u8 = 2;
pub const DESTROY_NOTIFY: u8 = 17; pub const UNMAP_NOTIFY: u8 = 18; pub const MAP_NOTIFY: u8 = 19; pub const REPARENT_NOTIFY: u8 = 21;
pub const CONFIGURE_X: u16 = 1; pub const CONFIGURE_Y: u16 = 2; pub const CONFIGURE_WIDTH: u16 = 4; pub const CONFIGURE_HEIGHT: u16 = 8; pub const CONFIGURE_SIBLING: u16 = 32; pub const CONFIGURE_STACK_MODE: u16 = 64; pub const STACK_ABOVE: u32 = 0; pub const STACK_BELOW: u32 = 1; pub const SUBSTRUCTURE_NOTIFY: u32 = 1 << 19; pub const SUBSTRUCTURE_REDIRECT: u32 = 1 << 20;

#[link(name = ":libxcb.so.1")]
#[link(name = ":libxkbcommon.so.0")]
#[link(name = ":libxkbcommon-x11.so.0")]
extern "C" {
    pub fn xcb_connect(displayname: *const c_char, screenp: *mut c_int) -> *mut Connection;
    pub fn xcb_connection_has_error(c: *mut Connection) -> c_int;
    pub fn xcb_disconnect(c: *mut Connection);
    pub fn xcb_get_setup(c: *mut Connection) -> *const Setup;
    pub fn xcb_setup_roots_iterator(r: *const Setup) -> ScreenIterator;
    pub fn xcb_screen_next(i: *mut ScreenIterator);
    pub fn xcb_generate_id(c: *mut Connection) -> u32;
    pub fn xcb_create_window(c: *mut Connection, depth: u8, wid: Window, parent: Window, x: i16, y: i16, width: u16, height: u16, border_width: u16, class: u16, visual: Visualid, value_mask: u32, value_list: *const u32) -> VoidCookie;
    pub fn xcb_create_gc(c: *mut Connection, cid: Gcontext, drawable: Window, value_mask: u32, value_list: *const u32) -> u32;
    pub fn xcb_change_gc_checked(c: *mut Connection, gc:Gcontext, value_mask:u32, value_list:*const u32)->VoidCookie;
    pub fn xcb_change_window_attributes(c: *mut Connection, window: Window, value_mask: u32, value_list: *const u32) -> u32;
    pub fn xcb_get_window_attributes(c: *mut Connection, window: Window) -> GetWindowAttributesCookie;
    pub fn xcb_get_window_attributes_reply(c: *mut Connection, cookie: GetWindowAttributesCookie, e: *mut *mut GenericError) -> *mut GetWindowAttributesReply;
    pub fn xcb_change_property(c: *mut Connection, mode: u8, window: Window, property: Atom, type_: Atom, format: u8, data_len: u32, data: *const c_void) -> u32;
    pub fn xcb_map_window(c: *mut Connection, window: Window) -> u32;
    pub fn xcb_delete_property(c: *mut Connection, window: Window, property: Atom) -> u32;
    pub fn xcb_reparent_window_checked(c: *mut Connection, window: Window, parent: Window, x: i16, y: i16) -> VoidCookie;
    pub fn xcb_map_window_checked(c: *mut Connection, window: Window) -> VoidCookie;
    pub fn xcb_unmap_window(c: *mut Connection, window: Window) -> u32;
    pub fn xcb_configure_window(c: *mut Connection, window: Window, value_mask: u16, value_list: *const u32) -> VoidCookie;
    pub fn xcb_configure_window_checked(c: *mut Connection, window: Window, value_mask: u16, value_list: *const u32) -> VoidCookie;
    pub fn xcb_send_event(c: *mut Connection, propagate: u8, destination: Window, event_mask: u32, event: *const c_char) -> VoidCookie;
    pub fn xcb_send_event_checked(c: *mut Connection, propagate: u8, destination: Window, event_mask: u32, event: *const c_char) -> VoidCookie;
    pub fn xcb_destroy_window(c: *mut Connection, window: Window) -> u32;
    pub fn xcb_create_pixmap_checked(c: *mut Connection, depth: u8, pid: u32, drawable: Window, width: u16, height: u16) -> VoidCookie;
    pub fn xcb_free_pixmap(c: *mut Connection, pixmap: u32) -> VoidCookie;
    pub fn xcb_put_image_checked(c: *mut Connection, format: u8, drawable: Window, gc: Gcontext, width: u16, height: u16, dst_x: i16, dst_y: i16, left_pad: u8, depth: u8, data_len: u32, data: *const u8) -> VoidCookie;
    pub fn xcb_request_check(c: *mut Connection, cookie: VoidCookie) -> *mut GenericError;
    pub fn xcb_get_maximum_request_length(c: *mut Connection) -> u32;
    pub fn xcb_flush(c: *mut Connection) -> c_int;
    pub fn xcb_poll_for_event(c: *mut Connection) -> *mut GenericEvent;
    pub fn xcb_get_file_descriptor(c: *mut Connection) -> c_int;
    pub fn xkb_context_new(flags: u32) -> *mut XkbContext;
    pub fn xkb_context_unref(context: *mut XkbContext);
    pub fn xkb_keymap_unref(keymap: *mut XkbKeymap);
    pub fn xkb_state_unref(state: *mut XkbState);
    pub fn xkb_x11_setup_xkb_extension(c: *mut Connection, major: c_int, minor: c_int, flags: u32, major_out: *mut c_int, minor_out: *mut c_int, base_event_out: *mut c_int, base_error_out: *mut c_int) -> c_int;
    pub fn xkb_x11_get_core_keyboard_device_id(c: *mut Connection) -> c_int;
    pub fn xkb_x11_keymap_new_from_device(context: *mut XkbContext, c: *mut Connection, device_id: c_int, flags: u32) -> *mut XkbKeymap;
    pub fn xkb_x11_state_new_from_device(keymap: *mut XkbKeymap, c: *mut Connection, device_id: c_int) -> *mut XkbState;
    pub fn xkb_state_update_key(state: *mut XkbState, key: u32, direction: u32) -> u32;
    pub fn xkb_state_key_get_one_sym(state: *mut XkbState, key: u32) -> u32;
    pub fn xkb_state_mod_name_is_active(state: *mut XkbState, name: *const c_char, component: u32) -> c_int;
    pub fn xkb_state_new(keymap: *mut XkbKeymap) -> *mut XkbState;
    pub fn xkb_state_update_mask(state: *mut XkbState, depressed_mods: u32, latched_mods: u32, locked_mods: u32, depressed_layout: u32, latched_layout: u32, locked_layout: u32) -> u32;
    pub fn xkb_state_key_get_utf32(state: *mut XkbState, key: u32) -> u32;
    pub fn xkb_state_serialize_layout(state: *mut XkbState, components: u32) -> u32;
    pub fn xkb_state_led_name_is_active(state: *mut XkbState, name: *const c_char) -> c_int;
    pub fn xkb_keymap_min_keycode(keymap: *mut XkbKeymap) -> u32;
    pub fn xkb_keymap_max_keycode(keymap: *mut XkbKeymap) -> u32;
    pub fn xkb_keymap_num_layouts(keymap: *mut XkbKeymap) -> u32;
    pub fn xkb_keymap_mod_get_index(keymap: *mut XkbKeymap, name: *const c_char) -> u32;
    pub fn xkb_keysym_to_utf32(keysym: u32) -> u32;
    pub fn xkb_compose_table_new_from_locale(context: *mut XkbContext, locale: *const c_char, flags: u32) -> *mut XkbComposeTable;
    pub fn xkb_compose_table_unref(table: *mut XkbComposeTable);
    pub fn xkb_compose_state_new(table: *mut XkbComposeTable, flags: u32) -> *mut XkbComposeState;
    pub fn xkb_compose_state_unref(state: *mut XkbComposeState);
    pub fn xkb_compose_state_feed(state: *mut XkbComposeState, keysym: u32) -> c_int;
    pub fn xkb_compose_state_get_status(state: *mut XkbComposeState) -> c_int;
    pub fn xkb_compose_state_get_one_sym(state: *mut XkbComposeState) -> u32;
    pub fn xcb_intern_atom(c: *mut Connection, only_if_exists: u8, name_len: u16, name: *const c_char) -> InternAtomCookie;
    pub fn xcb_intern_atom_reply(c: *mut Connection, cookie: InternAtomCookie, error: *mut *mut c_void) -> *mut InternAtomReply;
    pub fn xcb_get_property(c: *mut Connection, delete: u8, window: Window, property: Atom, type_: Atom, long_offset: u32, long_length: u32) -> GetPropertyCookie;
    pub fn xcb_get_property_reply(c: *mut Connection, cookie: GetPropertyCookie, error: *mut *mut c_void) -> *mut GetPropertyReply;
    pub fn xcb_get_property_value_length(reply: *const GetPropertyReply) -> c_int;
    pub fn xcb_get_property_value(reply: *const GetPropertyReply) -> *mut c_void;
    pub fn xcb_get_image(c: *mut Connection, format: u8, drawable: Window, x: i16, y: i16, width: u16, height: u16, plane_mask: u32) -> GetImageCookie;
    pub fn xcb_get_image_reply(c: *mut Connection, cookie: GetImageCookie, error: *mut *mut c_void) -> *mut GetImageReply;
    pub fn xcb_get_image_data(reply: *const GetImageReply) -> *mut u8;
    pub fn xcb_get_image_data_length(reply: *const GetImageReply) -> c_int;
    pub fn xcb_get_geometry(c: *mut Connection, drawable: Window) -> GetGeometryCookie;
    pub fn xcb_get_geometry_reply(c: *mut Connection, cookie: GetGeometryCookie, error: *mut *mut c_void) -> *mut GetGeometryReply;
    pub fn xcb_translate_coordinates(c: *mut Connection, src_window: Window, dst_window: Window, src_x: i16, src_y: i16) -> TranslateCoordinatesCookie;
    pub fn xcb_translate_coordinates_reply(c: *mut Connection, cookie: TranslateCoordinatesCookie, error: *mut *mut c_void) -> *mut TranslateCoordinatesReply;
    pub fn xcb_reparent_window(c: *mut Connection, window: Window, parent: Window, x: i16, y: i16) -> VoidCookie;
    pub fn xcb_query_tree(c: *mut Connection, window: Window) -> QueryTreeCookie;
    pub fn xcb_query_tree_reply(c: *mut Connection, cookie: QueryTreeCookie, error: *mut *mut c_void) -> *mut QueryTreeReply;
    pub fn xcb_query_tree_children(reply: *const QueryTreeReply) -> *mut Window;
    pub fn xcb_query_tree_children_length(reply: *const QueryTreeReply) -> c_int;
}

/// Pointer grabs and the input extension (`x11::clip`): the cursor clip a
/// confined window holds, and the raw device motion read while it holds it.
#[repr(C)] #[derive(Clone, Copy)] pub struct Cookie { pub sequence: c_uint }
#[repr(C)] pub struct Extension { _private: [u8; 0] }
#[repr(C)] pub struct QueryExtensionReply { pub response_type: u8, pub pad0: u8, pub sequence: u16, pub length: u32, pub present: u8, pub major_opcode: u8, pub first_event: u8, pub first_error: u8 }
#[repr(C)] pub struct GrabPointerReply { pub response_type: u8, pub status: u8, pub sequence: u16, pub length: u32 }
pub const GENERIC_EVENT: u8 = 35;
pub const WINDOW_CLASS_INPUT_ONLY: u16 = 2;
pub const GRAB_MODE_ASYNC: u8 = 1; pub const GRAB_STATUS_SUCCESS: u8 = 0;
pub const CURRENT_TIME: u32 = 0; pub const NONE: u32 = 0;
/// `XI_RawMotion` and the device selectors of the input extension.
pub const XI_RAW_MOTION: u16 = 17; pub const XI_ALL_DEVICES: u16 = 0; pub const XI_ALL_MASTER_DEVICES: u16 = 1;
/// `XIDeviceInfo` type of a slave pointer, the valuator class, and its relative mode.
pub const XI_SLAVE_POINTER: u16 = 3; pub const XI_VALUATOR_CLASS: u16 = 2; pub const XI_MODE_RELATIVE: u8 = 0;

#[link(name = ":libxcb-xinput.so.0")]
extern "C" {
    pub static mut xcb_input_id: Extension;
    pub fn xcb_get_extension_data(c: *mut Connection, ext: *mut Extension) -> *const QueryExtensionReply;
    pub fn xcb_grab_pointer(c: *mut Connection, owner_events: u8, grab_window: Window, event_mask: u16, pointer_mode: u8, keyboard_mode: u8, confine_to: Window, cursor: u32, time: u32) -> Cookie;
    pub fn xcb_grab_pointer_reply(c: *mut Connection, cookie: Cookie, error: *mut *mut GenericError) -> *mut GrabPointerReply;
    pub fn xcb_ungrab_pointer(c: *mut Connection, time: u32) -> VoidCookie;
    pub fn xcb_input_xi_query_version(c: *mut Connection, major: u16, minor: u16) -> Cookie;
    pub fn xcb_input_xi_query_version_reply(c: *mut Connection, cookie: Cookie, error: *mut *mut GenericError) -> *mut GenericEvent;
    pub fn xcb_input_xi_select_events(c: *mut Connection, window: Window, num_mask: u16, masks: *const u16) -> VoidCookie;
    pub fn xcb_input_xi_query_device(c: *mut Connection, deviceid: u16) -> Cookie;
    pub fn xcb_input_xi_query_device_reply(c: *mut Connection, cookie: Cookie, error: *mut *mut GenericError) -> *mut u8;
}

/// Per-client keyboard flags of the keyboard extension (`x11::keyboard`): a
/// held key repeats as further presses, not as release and press pairs.
#[repr(C)] pub struct PerClientFlagsReply { pub response_type: u8, pub device_id: u8, pub sequence: u16, pub length: u32, pub supported: u32, pub value: u32, pub auto_ctrls: u32, pub auto_ctrls_values: u32, pub pad0: [u8; 8] }
pub const XKB_USE_CORE_KBD: u16 = 0x100; pub const XKB_PER_CLIENT_DETECTABLE_AUTO_REPEAT: u32 = 1;

#[link(name = ":libxcb-xkb.so.1")]
extern "C" {
    pub fn xcb_xkb_per_client_flags(c: *mut Connection, device_spec: u16, change: u32, value: u32, ctrls_to_change: u32, auto_ctrls: u32, auto_ctrls_values: u32) -> Cookie;
    pub fn xcb_xkb_per_client_flags_reply(c: *mut Connection, cookie: Cookie, error: *mut *mut GenericError) -> *mut PerClientFlagsReply;
}
