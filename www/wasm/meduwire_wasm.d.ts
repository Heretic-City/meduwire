/* tslint:disable */
/* eslint-disable */

export class WasmMeduWireClient {
    free(): void;
    [Symbol.dispose](): void;
    complete_starknet_auth(sig_json: string): void;
    connect(relay_url: string): void;
    /**
     * Build frames to create or join an embedded/hosted room. Returns `room_id_hex`.
     * On `wasm32`, also transmits the frames immediately over `self.ws` if connected.
     */
    join_room(name: string, tier_str: string, hosted: boolean, embed_origin?: string | null, existing_room_id_hex?: string | null): string;
    list_hosted_rooms_frame(): Uint8Array;
    constructor(now_secs: number);
    poll_event_json(): string;
    prepare_starknet_auth_json(starknet_address_hex: string, now_secs: number): string;
    routing_id_hex(): string;
    send_room_text(room_id_hex: string, text: string): void;
    send_room_text_with_meta(room_id_hex: string, alias: string, source: string, text: string): void;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmmeduwireclient_free: (a: number, b: number) => void;
    readonly wasmmeduwireclient_complete_starknet_auth: (a: number, b: number, c: number) => [number, number];
    readonly wasmmeduwireclient_connect: (a: number, b: number, c: number) => [number, number];
    readonly wasmmeduwireclient_join_room: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number];
    readonly wasmmeduwireclient_list_hosted_rooms_frame: (a: number) => [number, number];
    readonly wasmmeduwireclient_new: (a: number) => number;
    readonly wasmmeduwireclient_poll_event_json: (a: number) => [number, number];
    readonly wasmmeduwireclient_prepare_starknet_auth_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly wasmmeduwireclient_routing_id_hex: (a: number) => [number, number];
    readonly wasmmeduwireclient_send_room_text: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly wasmmeduwireclient_send_room_text_with_meta: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number];
    readonly wasm_bindgen_eb646f4ce057c4f9___convert__closures_____invoke___web_sys_449dd386707c5f62___features__gen_ErrorEvent__ErrorEvent______true_: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_eb646f4ce057c4f9___convert__closures_____invoke___web_sys_449dd386707c5f62___features__gen_ErrorEvent__ErrorEvent______true__11: (a: number, b: number, c: any) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_destroy_closure: (a: number, b: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
