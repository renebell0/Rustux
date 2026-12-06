//! lib/bootconfig.c — XBC (extended boot config) parser, verbatim port.
//! The C code mutates the config buffer in place (NUL-terminating tokens);
//! modeled as a `Vec<u8>` with index cursors. Node indices are u16 with
//! 0 = absent sentinel for next/child and XBC_NODE_MAX = top-level parent.

pub const XBC_NODE_MAX: u16 = 8192;
pub const XBC_KEYLEN_MAX: usize = 256;
pub const XBC_DEPTH_MAX: usize = 16;
pub const XBC_VALUE: u16 = 0x8000;
pub const XBC_DATA_MAX: usize = (XBC_VALUE - 1) as usize;

pub const ENODEV: i32 = -19;
pub const EBUSY: i32 = -16;
pub const ERANGE: i32 = -34;
pub const ENOMEM: i32 = -12;
pub const EINVAL: i32 = -22;
pub const ENOENT: i32 = -2;

#[derive(Clone, Copy, Default)]
pub struct XbcNode {
    pub next: u16,
    pub child: u16,
    pub parent: u16,
    pub data: u16,
}

pub struct Xbc {
    pub nodes: Vec<XbcNode>,
    pub node_num: usize,
    pub data: Vec<u8>,
    pub data_size: usize,
    pub last_parent: Option<usize>,
    pub err_msg: &'static str,
    pub err_pos: i32,
    pub open_brace: [i32; XBC_DEPTH_MAX],
    pub brace_index: i32,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}
fn is_print(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}
fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

impl Default for Xbc {
    fn default() -> Self {
        Xbc {
            nodes: Vec::new(),
            node_num: 0,
            data: Vec::new(),
            data_size: 0,
            last_parent: None,
            err_msg: "",
            err_pos: -1,
            open_brace: [0; XBC_DEPTH_MAX],
            brace_index: 0,
        }
    }
}

impl Xbc {
    pub fn new() -> Self {
        Self::default()
    }

    fn strlen(&self, off: usize) -> usize {
        let mut n = 0;
        while off + n < self.data.len() && self.data[off + n] != 0 {
            n += 1;
        }
        n
    }

    /// xbc_node_get_data: offset string (caller must not hold across mutation)
    pub fn node_data(&self, idx: usize) -> Option<&[u8]> {
        let off = (self.nodes[idx].data & !XBC_VALUE) as usize;
        if off >= self.data_size {
            return None; // WARN_ON path
        }
        let len = self.strlen(off);
        Some(&self.data[off..off + len])
    }

    fn node_data_eq(&self, idx: usize, k: &[u8]) -> bool {
        match self.node_data(idx) {
            Some(d) => d == k,
            None => false,
        }
    }

    fn parse_error(&mut self, msg: &'static str, pos: usize) -> i32 {
        self.err_msg = msg;
        self.err_pos = pos as i32;
        EINVAL
    }

    pub fn get_info(&self) -> (Option<usize>, Option<usize>) {
        if self.data.is_empty() {
            return (None, None);
        }
        (Some(self.node_num), Some(self.data_size))
    }

    pub fn root_node(&self) -> Option<usize> {
        if self.data.is_empty() {
            None
        } else {
            Some(0)
        }
    }

    pub fn node_index(&self, idx: usize) -> u16 {
        idx as u16
    }

    pub fn node_get_parent(&self, idx: usize) -> Option<usize> {
        let p = self.nodes[idx].parent;
        if p == XBC_NODE_MAX {
            None
        } else {
            Some(p as usize)
        }
    }

    pub fn node_get_child(&self, idx: usize) -> Option<usize> {
        let c = self.nodes[idx].child;
        if c != 0 {
            Some(c as usize)
        } else {
            None
        }
    }

    pub fn node_get_next(&self, idx: usize) -> Option<usize> {
        let n = self.nodes[idx].next;
        if n != 0 {
            Some(n as usize)
        } else {
            None
        }
    }

    pub fn node_is_value(&self, idx: usize) -> bool {
        self.nodes[idx].data & XBC_VALUE != 0
    }

    pub fn node_is_key(&self, idx: usize) -> bool {
        !self.node_is_value(idx)
    }

    pub fn node_is_array(&self, idx: usize) -> bool {
        self.node_is_value(idx) && self.nodes[idx].child != 0
    }

    pub fn node_is_leaf(&self, idx: usize) -> bool {
        self.node_is_key(idx)
            && match self.node_get_child(idx) {
                None => true,
                Some(c) => self.node_is_value(c),
            }
    }

    pub fn node_get_subkey(&self, idx: usize) -> Option<usize> {
        match self.node_get_child(idx) {
            Some(c) if self.node_is_value(c) => self.node_get_next(c),
            other => other,
        }
    }

    fn init_node(&mut self, idx: usize, data_off: usize, flag: u16) -> i32 {
        if data_off >= XBC_DATA_MAX {
            return EINVAL; // WARN_ON path
        }
        self.nodes[idx].data = data_off as u16 | flag;
        self.nodes[idx].child = 0;
        self.nodes[idx].next = 0;
        0
    }

    fn add_node(&mut self, data_off: usize, flag: u16) -> Option<usize> {
        if self.node_num == XBC_NODE_MAX as usize {
            return None;
        }
        let idx = self.node_num;
        self.nodes.push(XbcNode::default());
        if self.init_node(idx, data_off, flag) < 0 {
            self.nodes.pop();
            return None;
        }
        self.node_num += 1;
        Some(idx)
    }

    fn last_sibling(&self, mut idx: usize) -> usize {
        while let Some(n) = self.node_get_next(idx) {
            idx = n;
        }
        idx
    }

    fn last_child(&self, mut idx: usize) -> usize {
        while let Some(c) = self.node_get_child(idx) {
            idx = c;
        }
        idx
    }

    fn add_sibling_impl(&mut self, data_off: usize, flag: u16, head: bool) -> Option<usize> {
        let node = self.add_node(data_off, flag);
        if let Some(nidx) = node {
            match self.last_parent {
                None => {
                    self.nodes[nidx].parent = XBC_NODE_MAX;
                    let sib = self.last_sibling(0);
                    self.nodes[sib].next = self.node_index(nidx);
                }
                Some(lp) => {
                    self.nodes[nidx].parent = lp as u16;
                    let lp_child = self.nodes[lp].child;
                    if lp_child == 0 || head {
                        self.nodes[nidx].next = lp_child;
                        self.nodes[lp].child = self.node_index(nidx);
                    } else {
                        let sib = self.last_sibling(lp_child as usize);
                        self.nodes[sib].next = self.node_index(nidx);
                    }
                }
            }
        } else {
            self.parse_error("Too many nodes", data_off);
        }
        node
    }

    fn add_sibling(&mut self, data_off: usize, flag: u16) -> Option<usize> {
        self.add_sibling_impl(data_off, flag, false)
    }

    fn add_head_sibling(&mut self, data_off: usize, flag: u16) -> Option<usize> {
        self.add_sibling_impl(data_off, flag, true)
    }

    fn add_child(&mut self, data_off: usize, flag: u16) -> Option<usize> {
        let node = self.add_sibling(data_off, flag);
        if node.is_some() {
            self.last_parent = node;
        }
        node
    }

    fn valid_keyword(&self, off: usize) -> bool {
        let mut i = off;
        if self.data[i] == 0 {
            return false;
        }
        while is_alnum(self.data[i]) || self.data[i] == b'-' || self.data[i] == b'_' {
            i += 1;
        }
        self.data[i] == 0
    }

    fn skip_comment(&self, mut p: usize) -> usize {
        // C: strchr(p, '\n') stops at the NUL terminator too
        while p < self.data.len() && self.data[p] != b'\n' && self.data[p] != 0 {
            p += 1;
        }
        if p < self.data.len() && self.data[p] == b'\n' {
            p + 1
        } else {
            p
        }
    }

    fn skip_spaces_until_newline(&self, mut p: usize) -> usize {
        while p < self.data.len() && is_space(self.data[p]) && self.data[p] != b'\n' {
            p += 1;
        }
        p
    }

    fn skip_spaces(&self, mut p: usize) -> usize {
        while p < self.data.len() && is_space(self.data[p]) {
            p += 1;
        }
        p
    }

    fn open_brace_push(&mut self, p: usize) -> i32 {
        if self.brace_index as usize >= XBC_DEPTH_MAX {
            return self.parse_error("Exceed max depth of braces", p);
        }
        self.open_brace[self.brace_index as usize] = self.last_parent.map_or(-1, |v| v as i32);
        self.brace_index += 1;
        0
    }

    fn close_brace_pop(&mut self, p: usize) -> i32 {
        self.brace_index -= 1;
        let lp_idx = self.last_parent.map_or(-1, |v| v as i32);
        if self.last_parent.is_none()
            || self.brace_index < 0
            || self.open_brace[self.brace_index as usize] != lp_idx
        {
            return self.parse_error("Unexpected closing brace", p);
        }
        if self.brace_index == 0 {
            self.last_parent = None;
        } else {
            self.last_parent = Some(self.open_brace[self.brace_index as usize - 1] as usize);
        }
        0
    }

    /// __xbc_parse_value: returns (delimiter_char, new_v, new_next) or error
    fn parse_value(&mut self, v_in: usize) -> Result<(i32, usize, usize), i32> {
        let mut v = v_in;
        let mut quotes: u8 = 0;
        if self.data[v] == b'"' || self.data[v] == b'\'' {
            quotes = self.data[v];
            v += 1;
        }
        let mut p = v - 1;
        let mut c: i32;
        let mut goto_skip_trim = false;
        loop {
            p += 1;
            if p >= self.data.len() || self.data[p] == 0 {
                c = 0;
                break;
            }
            c = self.data[p] as i32;
            if !is_print(self.data[p]) && !is_space(self.data[p]) {
                return Err(self.parse_error("Non printable value", p));
            }
            if quotes != 0 {
                if c != quotes as i32 {
                    continue;
                }
                quotes = 0;
                self.data[p] = 0;
                p += 1;
                p = self.skip_spaces_until_newline(p);
                c = if p < self.data.len() {
                    self.data[p] as i32
                } else {
                    0
                };
                if c != 0 && !b",;\n#}".contains(&(c as u8)) {
                    return Err(self.parse_error("No value delimiter", p));
                }
                if p < self.data.len() && self.data[p] != 0 {
                    p += 1;
                }
                goto_skip_trim = true;
                break;
            }
            if b",;\n#}".contains(&(c as u8)) {
                self.data[p] = 0;
                p += 1;
                break;
            }
        }
        if quotes != 0 {
            return Err(self.parse_error("No closing quotes", p));
        }
        if !goto_skip_trim {
            // v = strim(v): trailing NUL + leading skip (lib/string_helpers.c)
            let size = self.strlen(v);
            if size != 0 {
                let mut end = v + size;
                while end > v && is_space(self.data[end - 1]) {
                    end -= 1;
                }
                self.data[end] = 0;
            }
            while v < self.data.len() && is_space(self.data[v]) {
                v += 1;
            }
        }
        if c == '#' as i32 {
            p = self.skip_comment(p);
            c = '\n' as i32;
        }
        Ok((c, v, p))
    }

    fn parse_array(&mut self, v_in: usize) -> Result<(i32, usize), i32> {
        let mut v = v_in;
        let mut c: i32;
        let lp = self.last_parent.unwrap();
        if self.nodes[lp].child != 0 {
            self.last_parent = Some(self.node_get_child(lp).unwrap());
        }
        loop {
            let mut next = self.skip_spaces(v);
            while next < self.data.len() && self.data[next] == b'#' {
                next = self.skip_comment(next);
                next = self.skip_spaces(next);
            }
            v = next;
            let (c2, nv, nnext) = self.parse_value(v)?;
            c = c2;
            v = nv;
            let node = self.add_child(v, XBC_VALUE);
            if node.is_none() {
                return Err(ENOMEM);
            }
            v = nnext;
            if c != ',' as i32 {
                break;
            }
        }
        Ok((c, v))
    }

    fn find_match_node(&self, mut node: Option<usize>, k: &[u8]) -> Option<usize> {
        while let Some(n) = node {
            if self.node_data_eq(n, k) {
                return Some(n);
            }
            node = self.node_get_next(n);
        }
        None
    }

    fn add_key(&mut self, k: usize) -> i32 {
        if !self.valid_keyword(k) {
            return self.parse_error("Invalid keyword", k);
        }
        if self.node_num == 0 {
            if self.add_child(k, 0).is_none() {
                return ENOMEM;
            }
            return 0;
        }
        let node = match self.last_parent {
            None => self.find_match_node(Some(0), &self.data[k..self.strlen(k) + k]),
            Some(lp) => {
                let mut child = self.node_get_child(lp);
                if let Some(c) = child {
                    if self.node_is_value(c) {
                        child = self.node_get_next(c);
                    }
                }
                let len = self.strlen(k);
                self.find_match_node(child, &self.data[k..k + len])
            }
        };
        if let Some(n) = node {
            self.last_parent = Some(n);
        } else if self.add_child(k, 0).is_none() {
            return ENOMEM;
        }
        0
    }

    fn parse_keys(&mut self, k_in: usize) -> i32 {
        let mut k = k_in;
        // k = strim(k): trailing NUL + leading skip
        let len = self.strlen(k);
        if len != 0 {
            let mut end = k + len;
            while end > k && is_space(self.data[end - 1]) {
                end -= 1;
            }
            self.data[end] = 0;
        }
        while k < self.data.len() && is_space(self.data[k]) {
            k += 1;
        }
        loop {
            // find '.' from k
            let mut p = k;
            while p < self.data.len() && self.data[p] != 0 && self.data[p] != b'.' {
                p += 1;
            }
            if p >= self.data.len() || self.data[p] == 0 {
                break;
            }
            self.data[p] = 0;
            p += 1;
            let ret = self.add_key(k);
            if ret != 0 {
                return ret;
            }
            k = p;
        }
        self.add_key(k)
    }

    fn parse_kv(&mut self, k: usize, v_in: usize, op: u8) -> Result<usize, i32> {
        let prev_parent = self.last_parent;
        let ret = self.parse_keys(k);
        if ret != 0 {
            return Err(ret);
        }

        let mut v = self.skip_spaces_until_newline(v_in);
        let mut c: i32;
        let mut next;
        if v < self.data.len() && self.data[v] == b'#' {
            next = self.skip_comment(v);
            self.data[v] = 0;
            c = '\n' as i32;
        } else {
            let (c2, nv, nnext) = self.parse_value(v)?;
            c = c2;
            v = nv;
            next = nnext;
        }

        let child = self.node_get_child(self.last_parent.unwrap());
        let mut goto_array = false;
        if let Some(ch) = child {
            if self.node_is_value(ch) {
                if op == b'=' {
                    return Err(self.parse_error("Value is redefined", v));
                }
                if op == b':' {
                    let nidx = self.nodes[ch].next;
                    if self.init_node(ch, v, XBC_VALUE) < 0 {
                        return Err(self.parse_error("Failed to override value", v));
                    }
                    self.nodes[ch].next = nidx;
                    goto_array = true;
                } else {
                    // op must be '+'
                    self.last_parent = Some(self.last_child(ch));
                }
            }
        }
        if !goto_array && self.add_head_sibling(v, XBC_VALUE).is_none() {
            return Err(ENOMEM);
        }
        if c == ',' as i32 {
            let (c2, nnext) = self.parse_array(next)?;
            c = c2;
            next = nnext;
        }

        self.last_parent = prev_parent;

        if c == '}' as i32 {
            let ret = self.close_brace_pop(next - 1);
            if ret < 0 {
                return Err(ret);
            }
        }
        Ok(next)
    }

    fn parse_key(&mut self, k_in: usize, n: usize) -> Result<usize, i32> {
        let mut k = k_in;
        let prev_parent = self.last_parent;
        let len = self.strlen(k);
        if len != 0 {
            let mut end = k + len;
            while end > k && is_space(self.data[end - 1]) {
                end -= 1;
            }
            self.data[end] = 0;
        }
        while k < self.data.len() && is_space(self.data[k]) {
            k += 1;
        }
        if self.data[k] != 0 {
            let ret = self.parse_keys(k);
            if ret != 0 {
                return Err(ret); // C: if (ret) return ret — error propagates, *k not updated
            }
            self.last_parent = prev_parent;
        }
        Ok(n)
    }

    fn open_brace_at(&mut self, k: usize, n: usize) -> Result<usize, i32> {
        let ret = self.parse_keys(k);
        if ret != 0 {
            return Err(ret);
        }
        let r = self.open_brace_push(n - 1);
        if r < 0 {
            return Err(r);
        }
        Ok(n)
    }

    fn close_brace_at(&mut self, k: usize, n: usize) -> Result<usize, i32> {
        let n2 = self.parse_key(k, n)?;
        let r = self.close_brace_pop(n2 - 1);
        if r < 0 {
            return Err(r);
        }
        Ok(n2)
    }

    fn verify_tree(&mut self) -> i32 {
        if self.brace_index != 0 {
            let n = self.open_brace[self.brace_index as usize - 1];
            let pos = self.nodes[n as usize].data & !XBC_VALUE;
            return self.parse_error("Brace is not closed", pos as usize);
        }
        if self.node_num == 0 {
            self.parse_error("Empty config", 0);
            return ENOENT;
        }
        let mut n = 0usize;
        let mut depth = 1usize;
        let mut len = 0usize;
        loop {
            let wlen = self.strlen((self.nodes[n].data & !XBC_VALUE) as usize) + 1;
            len += wlen;
            if len > XBC_KEYLEN_MAX {
                let pos = (self.nodes[n].data & !XBC_VALUE) as usize;
                return self.parse_error("Too long key length", pos);
            }
            match self.node_get_subkey(n) {
                Some(m) => {
                    n = m;
                    depth += 1;
                    if depth > XBC_DEPTH_MAX {
                        let pos = (self.nodes[n].data & !XBC_VALUE) as usize;
                        return self.parse_error("Too many key words", pos);
                    }
                    continue;
                }
                None => {
                    len -= wlen;
                    let mut m = self.node_get_next(n);
                    while m.is_none() {
                        match self.node_get_parent(n) {
                            None => break,
                            Some(p) => {
                                n = p;
                                len -= self.strlen((self.nodes[n].data & !XBC_VALUE) as usize) + 1;
                                depth -= 1;
                                m = self.node_get_next(n);
                            }
                        }
                    }
                    match m {
                        Some(m) => n = m,
                        None => break,
                    }
                }
            }
        }
        0
    }

    fn parse_tree(&mut self) -> i32 {
        self.last_parent = None;
        let mut p = 0usize;
        let mut ret = 0i32;
        loop {
            // q = strpbrk(p, "{}=+;:\n#")
            let mut q = p;
            while q < self.data.len() && self.data[q] != 0 {
                if b"{}=+;:\n#".contains(&self.data[q]) {
                    break;
                }
                q += 1;
            }
            if q >= self.data.len() || self.data[q] == 0 {
                p = self.skip_spaces(p);
                if p < self.data.len() && self.data[p] != 0 {
                    ret = self.parse_error("No delimiter", p);
                }
                break;
            }
            let c = self.data[q];
            self.data[q] = 0;
            q += 1;
            match c {
                b':' | b'+' => {
                    // C: if (*q++ != '=') — q advances regardless
                    let next = if q < self.data.len() { self.data[q] } else { 0 };
                    q += 1;
                    if next != b'=' {
                        let msg = if c == b'+' {
                            "Wrong '+' operator"
                        } else {
                            "Wrong ':' operator"
                        };
                        ret = self.parse_error(msg, q - 2);
                        if ret < 0 {
                            break;
                        }
                        continue;
                    }
                    match self.parse_kv(p, q, c) {
                        Ok(np) => p = np,
                        Err(e) => {
                            ret = e;
                        }
                    }
                }
                b'=' => match self.parse_kv(p, q, c) {
                    Ok(np) => p = np,
                    Err(e) => {
                        ret = e;
                    }
                },
                b'{' => match self.open_brace_at(p, q) {
                    Ok(np) => p = np,
                    Err(e) => {
                        ret = e;
                    }
                },
                b'#' => {
                    q = self.skip_comment(q);
                    match self.parse_key(p, q) {
                        Ok(np) => p = np,
                        Err(e) => {
                            ret = e;
                        }
                    }
                }
                b';' | b'\n' => match self.parse_key(p, q) {
                    Ok(np) => p = np,
                    Err(e) => {
                        ret = e;
                    }
                },
                b'}' => match self.close_brace_at(p, q) {
                    Ok(np) => p = np,
                    Err(e) => {
                        ret = e;
                    }
                },
                _ => unreachable!(),
            }
            if ret != 0 {
                break;
            }
        }

        if ret == 0 {
            while p < self.data_size - 1 && self.data[p] == 0 {
                p += 1;
            }
            if p < self.data_size - 1 {
                ret = self.parse_error("Unexpected data after null character", p);
            }
        }
        ret
    }

    pub fn exit(&mut self) {
        self.data = Vec::new();
        self.data_size = 0;
        self.node_num = 0;
        self.nodes = Vec::new();
        self.brace_index = 0;
    }

    /// xbc_init: returns node count (>0) or -errno
    pub fn init(&mut self, input: &[u8]) -> i32 {
        self.err_pos = -1;
        if !self.data.is_empty() {
            self.err_msg = "Bootconfig is already initialized";
            return EBUSY;
        }
        let size = input.len();
        if size > XBC_DATA_MAX || size == 0 {
            self.err_msg = if size != 0 {
                "Config data is too big"
            } else {
                "Config data is empty"
            };
            return ERANGE;
        }
        self.data = input.to_vec();
        self.data.push(0);
        self.data_size = size + 1;
        self.nodes = Vec::with_capacity(XBC_NODE_MAX as usize);

        let mut ret = self.parse_tree();
        if ret == 0 {
            ret = self.verify_tree();
        }
        if ret < 0 {
            self.exit();
        } else {
            ret = self.node_num as i32;
        }
        ret
    }
}

impl Xbc {
    /// xbc_node_compose_key_after: compose the partial key of `node` starting
    /// right after `root` into buf; returns total length or -errno.
    pub fn compose_key_after(
        &self,
        root: Option<usize>,
        node_in: Option<usize>,
        buf: &mut [u8],
    ) -> i32 {
        let mut keys = [0u16; XBC_DEPTH_MAX];
        let mut depth = 0usize;
        let mut total = 0usize;
        let mut size = buf.len();
        let mut node = node_in;

        while let Some(n) = node {
            if self.node_is_value(n) {
                node = self.node_get_parent(n);
            } else {
                break;
            }
        }

        if node.is_none() || node == root {
            return EINVAL;
        }

        while let Some(n) = node {
            if n == root.unwrap_or(usize::MAX) && root.is_some() {
                break;
            }
            if depth == XBC_DEPTH_MAX {
                return ERANGE;
            }
            keys[depth] = n as u16;
            depth += 1;
            node = self.node_get_parent(n);
            if root.is_some() && node.is_none() {
                return EINVAL;
            }
            if root.is_none() && node.is_none() {
                break;
            }
        }

        let mut wpos = 0usize;
        while depth > 0 {
            depth -= 1;
            let n = keys[depth] as usize;
            let d = self.node_data(n).unwrap_or(&[]);
            let sep: &[u8] = if depth != 0 { b"." } else { b"" };
            let need = d.len() + sep.len();
            // snprintf semantics: ret is would-be length
            let ret = need as i32;
            if ret < 0 {
                return ret;
            }
            if ret as usize >= size {
                // snprintf truncation: write size-1 chars + NUL, then stop
                if size > 0 {
                    let seg = &[d, sep].concat();
                    buf[wpos..wpos + size - 1].copy_from_slice(&seg[..size - 1]);
                    buf[wpos + size - 1] = 0;
                }
                size = 0;
            } else {
                buf[wpos..wpos + need].copy_from_slice(&[d, sep].concat());
                buf[wpos + need] = 0; // snprintf NUL-terminates
                size -= ret as usize;
                wpos += ret as usize;
            }
            total += ret as usize;
        }
        total as i32
    }

    /// xbc_node_find_next_leaf
    pub fn find_next_leaf(&self, root: Option<usize>, node_in: Option<usize>) -> Option<usize> {
        if self.data.is_empty() {
            return None;
        }
        let node = if node_in.is_none() {
            root.or(Some(0))
        } else {
            let n = node_in.unwrap_or(0);
            if let Some(next) = self.node_get_subkey(n) {
                return self.descend_to_leaf(Some(next));
            }
            if Some(n) == root {
                return None;
            }
            let mut cur = n;
            while self.nodes[cur].next == 0 {
                let Some(p) = self.node_get_parent(cur) else {
                    return None; // WARN_ON path
                };
                cur = p;
                if Some(cur) == root {
                    return None;
                }
            }
            self.node_get_next(cur)
        };
        self.descend_to_leaf(node)
    }

    fn descend_to_leaf(&self, node: Option<usize>) -> Option<usize> {
        let mut n = node;
        while let Some(cur) = n {
            if self.node_is_leaf(cur) {
                return Some(cur);
            }
            n = self.node_get_child(cur);
        }
        None
    }

    /// xbc_node_find_next_key_value: returns the value bytes and updates leaf
    pub fn find_next_key_value(
        &self,
        root: Option<usize>,
        leaf: &mut Option<usize>,
    ) -> Option<Vec<u8>> {
        *leaf = self.find_next_leaf(root, *leaf);
        let l = (*leaf)?;
        if self.nodes[l].child != 0 {
            let c = self.node_get_child(l)?;
            self.node_data(c).map(|d| d.to_vec())
        } else {
            Some(Vec::new()) // No value key
        }
    }

    /// xbc_snprint_cmdline_filter: render keys as a cmdline string.
    /// Returns the would-be length (snprintf semantics).
    pub fn snprint_cmdline_filter(&self, buf: &mut [u8], root: Option<usize>) -> i32 {
        let mut len = 0usize;
        let size = buf.len();
        let mut knode: Option<usize> = None;
        let mut namebuf = [0u8; XBC_KEYLEN_MAX];
        loop {
            let val = self.find_next_key_value(root, &mut knode);
            let k = match knode {
                None => break,
                Some(k) => k,
            };
            if Some(k) == root {
                continue;
            }
            let ret = self.compose_key_after(root, Some(k), &mut namebuf);
            if ret < 0 {
                return ret;
            }
            let key = &namebuf[..ret as usize];
            let vnode = self.node_get_child(k);
            let emit = |item: &[u8], len: &mut usize, buf: &mut [u8], size: usize| {
                let rest = size.saturating_sub(*len);
                let _ = rest;
                let ret = item.len() as i32;
                if *len < size {
                    let w = (item.len()).min(size - *len);
                    buf[*len..*len + w].copy_from_slice(&item[..w]);
                }
                *len += ret as usize;
                ret
            };
            match vnode {
                None => {
                    let mut item = key.to_vec();
                    item.push(b' ');
                    if emit(&item, &mut len, buf, size) < 0 {
                        return -1;
                    }
                }
                Some(v) => {
                    // xbc_array_for_each_value
                    let mut anode = Some(v);
                    while let Some(a) = anode {
                        let val = self.node_data(a).unwrap_or(&[]);
                        let q: &[u8] = if val
                            .iter()
                            .any(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
                        {
                            b"\""
                        } else {
                            b""
                        };
                        let mut item = key.to_vec();
                        item.push(b'=');
                        item.extend_from_slice(q);
                        item.extend_from_slice(val);
                        item.extend_from_slice(q);
                        item.push(b' ');
                        if emit(&item, &mut len, buf, size) < 0 {
                            return -1;
                        }
                        anode = self.node_get_child(a);
                    }
                }
            }
            let _ = val;
        }
        len as i32
    }
}

impl Xbc {
    /// Convenience: find_value returning owned bytes (test helper)
    pub fn find_value_str(&self, key: &[u8]) -> Option<Vec<u8>> {
        let node = self.find_subkey_idx(None, key)?;
        if !self.node_is_key(node) {
            return None;
        }
        // upstream: a key with no value node yields the empty string
        match self.node_get_child(node) {
            None => Some(Vec::new()),
            Some(child) if !self.node_is_value(child) => None,
            Some(child) => self.node_data(child).map(|d| d.to_vec()),
        }
    }

    /// xbc_node_find_subkey by byte slice
    pub fn find_subkey_idx(&self, parent: Option<usize>, key: &[u8]) -> Option<usize> {
        let mut node = match parent {
            Some(p) => self.node_get_subkey(p),
            None => self.root_node(),
        };
        let mut key = key;
        while let Some(n) = node {
            if !self.node_is_key(n) {
                break;
            }
            // match_prefix
            let d = self.node_data(n)?;
            if key.len() < d.len() || &key[..d.len()] != d {
                node = self.node_get_next(n);
                continue;
            }
            key = &key[d.len()..];
            if key.first() == Some(&b'.') {
                key = &key[1..];
            } else if !key.is_empty() {
                node = self.node_get_next(n);
                continue;
            }
            if key.is_empty() {
                return Some(n);
            }
            node = self.node_get_subkey(n);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init(cfg: &[u8]) -> (i32, Xbc) {
        let mut x = Xbc::new();
        let ret = x.init(cfg);
        (ret, x)
    }

    #[test]
    fn simple_kv() {
        let (ret, x) = init(b"key = value");
        assert_eq!(ret, 2);
        assert_eq!(x.find_value_str(b"key"), Some(b"value".to_vec()));
    }

    #[test]
    fn dotted_arrays_append() {
        let (ret, x) = init(b"a.b.c = 1\na.b.d = 2\nx = \"q v\", w\ny = 1\ny += 2");
        assert!(ret > 0);
        assert_eq!(x.find_value_str(b"a.b.c"), Some(b"1".to_vec()));
        assert_eq!(x.find_value_str(b"a.b.d"), Some(b"2".to_vec()));
        assert_eq!(x.find_value_str(b"x"), Some(b"q v".to_vec()));
        // append: the container keeps the first value (upstream semantics)
        assert_eq!(x.find_value_str(b"y"), Some(b"1".to_vec()));
    }

    #[test]
    fn error_classes() {
        let (ret, x) = init(b"");
        assert_eq!(ret, ERANGE);
        assert_eq!(x.err_msg, "Config data is empty");
        assert_eq!(x.err_pos, -1);
        let big = vec![b'a'; 33000];
        let (ret, x) = init(&big);
        assert_eq!(ret, ERANGE);
        assert_eq!(x.err_msg, "Config data is too big");
        let (ret, x) = init(b"a {\n b = 1\n");
        assert_eq!(ret, EINVAL);
        assert_eq!(x.err_msg, "Brace is not closed");
        let (ret, x) = init(b"key = \"unterminated");
        assert_eq!(ret, EINVAL);
        assert_eq!(x.err_msg, "No closing quotes");
        let (ret, x) = init(b"!bad = v");
        assert_eq!(ret, EINVAL);
        assert_eq!(x.err_msg, "Invalid keyword");
        let (ret, x) = init(b"key = v\nkey = w");
        assert_eq!(ret, EINVAL);
        assert_eq!(x.err_msg, "Value is redefined");
        let (ret, x) = init(b"key = v\nkey : w");
        assert_eq!(ret, EINVAL);
        assert_eq!(x.err_msg, "Wrong ':' operator");
    }

    #[test]
    fn double_init_is_ebusy() {
        let mut x = Xbc::new();
        assert!(x.init(b"a = 1\n") > 0);
        assert_eq!(x.init(b"b = 2\n"), EBUSY);
    }

    #[test]
    fn cmdline_renderer() {
        // first top-level subtree only (upstream leaf-walk semantics)
        let (ret, x) = init(b"a.b = 1\nc = \"two words\"");
        assert!(ret > 0);
        let mut cl = [0u8; 1024];
        let cln = x.snprint_cmdline_filter(&mut cl, x.root_node());
        assert_eq!(cln, 4);
        assert_eq!(&cl[..4], b"b=1 ");
        // leaf-root subtree renders nothing (root key skipped)
        let cnode = x.find_subkey_idx(None, b"c").unwrap();
        assert_eq!(x.snprint_cmdline_filter(&mut cl, Some(cnode)), 0);
    }

    #[test]
    fn comments_and_empty_values() {
        let (ret, x) = init(b"# comment\nkey = # comment value\nk2\n");
        assert!(ret > 0);
        assert_eq!(x.find_value_str(b"key"), Some(Vec::new()));
        assert_eq!(x.find_value_str(b"k2"), Some(Vec::new()));
    }

    #[test]
    fn truncation_never_panics() {
        for cut in 0..=14 {
            let (ret, mut x) = init(&b"a.b = 1\nc = 2\n"[..cut]);
            assert!(ret > 0 || ret == EINVAL || ret == ENOENT || ret == ERANGE);
            x.exit();
        }
    }
}

#[cfg(test)]
mod audit_regressions {
    use super::*;

    #[test]
    fn compose_key_after_truncation_matches_c() {
        // audit F1: truncated buffers must return the would-be length
        // cleanly (like C's snprintf), never panic
        let mut x = Xbc::new();
        assert!(x.init(b"a.b.c = 1") > 0);
        let leaf = x.find_subkey_idx(None, b"a.b.c").unwrap();
        let mut small = [0u8; 2];
        let r = x.compose_key_after(None, Some(leaf), &mut small);
        assert_eq!(r, 5); // would-be length "a.b.c"
        assert_eq!(&small, b"a\0"); // snprintf: 1 char + NUL, no panic
        let mut exact = [0u8; 5];
        assert_eq!(x.compose_key_after(None, Some(leaf), &mut exact), 5);
        assert_eq!(&exact[..4], b"a.b."); // per-call snprintf NUL lands at index 4
        assert_eq!(exact[4], 0);
    }
}
