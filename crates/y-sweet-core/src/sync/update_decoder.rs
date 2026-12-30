use std::sync::Arc;
use yrs::{
    block::ClientID,
    encoding::read::{Cursor, Error, Read},
    updates::decoder::{Decode, Decoder, DecoderV1},
    Any, Update, ID,
};

const MAX_DEPTH: usize = 128;
const ITEM_JSON: u8 = 2;
const ANY_ARRAY: u8 = 117;
const ANY_MAP: u8 = 118;

/// `Update::decode_v1`, but text that is not UTF-8 and values nested too deep return an error,
/// and the entry count of a value does not reserve memory.
pub fn decode_update(data: &[u8]) -> Result<Update, Error> {
    super::check_count(data)?;
    Update::decode(&mut UpdateDecoder(DecoderV1::from(data)))
}

struct UpdateDecoder<'a>(DecoderV1<'a>);

impl UpdateDecoder<'_> {
    fn range_count_fits(&mut self) -> Result<bool, Error> {
        let mut rest = Cursor::new(self.0.read_to_end()?);
        let _client: u32 = rest.read_var()?;
        let count: u32 = rest.read_var()?;
        Ok(count as usize <= (rest.buf.len() - rest.next) / 2)
    }

    fn read_any_at(&mut self, depth: usize) -> Result<Any, Error> {
        let tag = match self.0.read_to_end()?.first() {
            Some(&tag @ (ANY_ARRAY | ANY_MAP)) => tag,
            _ => return Any::decode(self),
        };
        if depth == MAX_DEPTH {
            return Err(Error::UnexpectedValue);
        }
        self.read_u8()?;
        let len: usize = self.read_var()?;
        // Collecting into a `Result` does not reserve memory for `len`.
        if tag == ANY_ARRAY {
            let items: Result<_, Error> = (0..len).map(|_| self.read_any_at(depth + 1)).collect();
            return Ok(Any::Array(items?));
        }
        let entry = |_| Ok((self.read_string()?.to_owned(), self.read_any_at(depth + 1)?));
        let entries: Result<_, Error> = (0..len).map(entry).collect();
        Ok(Any::Map(Arc::new(entries?)))
    }
}

impl Read for UpdateDecoder<'_> {
    fn read_u8(&mut self) -> Result<u8, Error> {
        self.0.read_u8()
    }
    fn read_exact(&mut self, len: usize) -> Result<&[u8], Error> {
        self.0.read_exact(len)
    }
    fn read_string(&mut self) -> Result<&str, Error> {
        super::read_text(&mut self.0)
    }
}

// The methods that read text do not delegate, because `DecoderV1` does not check it.
impl Decoder for UpdateDecoder<'_> {
    fn read_any(&mut self) -> Result<Any, Error> {
        self.read_any_at(0)
    }
    fn read_json(&mut self) -> Result<Any, Error> {
        Any::from_json(self.read_string()?)
    }
    fn read_key(&mut self) -> Result<Arc<str>, Error> {
        Ok(self.read_string()?.into())
    }

    /// Called before each client of the delete set. yrs then reserves memory for the range count.
    fn reset_ds_cur_val(&mut self) {
        // Every range takes at least two bytes. An empty decoder makes the next read fail.
        if !self.range_count_fits().unwrap_or(false) {
            self.0 = DecoderV1::from(&[][..]);
        }
    }
    fn read_ds_clock(&mut self) -> Result<u32, Error> {
        self.0.read_ds_clock()
    }
    fn read_ds_len(&mut self) -> Result<u32, Error> {
        self.0.read_ds_len()
    }
    fn read_left_id(&mut self) -> Result<ID, Error> {
        self.0.read_left_id()
    }
    fn read_right_id(&mut self) -> Result<ID, Error> {
        self.0.read_right_id()
    }
    fn read_client(&mut self) -> Result<ClientID, Error> {
        self.0.read_client()
    }
    fn read_info(&mut self) -> Result<u8, Error> {
        let info = self.0.read_info()?;
        // yrs reads one text too many for this kind, and then cannot read its own output.
        if info & 0b1111 == ITEM_JSON {
            return Err(Error::UnexpectedValue);
        }
        Ok(info)
    }
    fn read_parent_info(&mut self) -> Result<bool, Error> {
        self.0.read_parent_info()
    }
    fn read_type_ref(&mut self) -> Result<u8, Error> {
        self.0.read_type_ref()
    }
    fn read_len(&mut self) -> Result<u32, Error> {
        self.0.read_len()
    }
    fn read_to_end(&mut self) -> Result<&[u8], Error> {
        self.0.read_to_end()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use yrs::{
        types::Attrs, updates::encoder::Encode, Array, Doc, Map, ReadTxn, StateVector, Text,
        Transact, XmlElementPrelim, XmlFragment,
    };

    /// An update that inserts one `Any` value into the root array "t".
    fn update_with_any(value: &[u8]) -> Vec<u8> {
        [&[1, 1, 7, 0, 8, 1, 1, b't', 1], value, &[0]].concat()
    }

    #[test]
    fn text_that_is_not_utf8_is_an_error() {
        let update = |text: u8| [1, 1, 7, 0, 4, 1, 1, b't', 1, text, 0];
        assert!(decode_update(&update(b'a')).is_ok());
        assert!(decode_update(&update(0xf2)).is_err());
    }

    #[test]
    fn json_item_is_an_error() {
        let data = [1, 1, 8, 0, ITEM_JSON, 1, 1, b't', 1, 1, b'1', 1, b'2', 0];
        let encoded = Update::decode_v1(&data).unwrap().encode_v1();
        assert!(Update::decode_v1(&encoded).is_err());
        assert!(decode_update(&data).is_err());
    }

    #[test]
    fn count_larger_than_the_data_is_an_error() {
        for tag in [ANY_ARRAY, ANY_MAP] {
            assert!(decode_update(&update_with_any(&[tag, 0])).is_ok());
            let value = [tag, 0x80, 0x80, 0x80, 0x80, 0x20];
            assert!(decode_update(&update_with_any(&value)).is_err());
        }
    }

    #[test]
    fn range_count_larger_than_the_data_is_an_error() {
        for count in [&[2][..], &[0xff, 0xff, 0xff, 0xff, 0x0f]] {
            let client = [&[7], count, &[0, 1, 5]].concat();
            assert!(decode_update(&[&[0, 1], &client[..]].concat()).is_err());

            // The count is no longer there when yrs reads it.
            let mut decoder = UpdateDecoder(DecoderV1::from(&client[..]));
            decoder.reset_ds_cur_val();
            assert!(decoder.read_to_end().unwrap().is_empty());
        }
    }

    #[test]
    fn delete_set_of_several_clients_decodes_as_before() {
        let ranges = [
            &[1, 1, 0, 5][..],
            &[2, 2, 0, 1, 3, 2],
            &[3, 3, 0, 1, 2, 1, 4, 1],
        ];
        let data = [&[0, 3][..], &ranges.concat()].concat();
        let decoded = decode_update(&data).unwrap();
        assert!(decoded == Update::decode_v1(&data).unwrap());
        assert_eq!(decoded.encode_v1().len(), data.len());
    }

    #[test]
    fn value_nested_too_deep_is_an_error() {
        let nested = |depth| [[ANY_ARRAY, 1].repeat(depth), vec![126]].concat();
        assert!(decode_update(&update_with_any(&nested(MAX_DEPTH))).is_ok());
        assert!(decode_update(&update_with_any(&nested(MAX_DEPTH + 1))).is_err());
    }

    #[test]
    fn valid_update_decodes_as_before() {
        let doc = Doc::new();
        let text = doc.get_or_insert_text("text");
        let xml = doc.get_or_insert_xml_fragment("xml");
        let map = doc.get_or_insert_map("map");
        let array = doc.get_or_insert_array("array");
        let mut txn = doc.transact_mut();
        text.push(&mut txn, "hello 👋🏽 வணக்கம் 你好");
        text.format(&mut txn, 0, 5, Attrs::from([("bold".into(), true.into())]));
        text.remove_range(&mut txn, 1, 2);
        xml.push_back(&mut txn, XmlElementPrelim::empty("paragraph"));
        let json = r#"{"a":[1,2.5,"é",{"b":[null,true,{}]}],"c":{"d":[]}}"#;
        let value = Any::from_json(json).unwrap();
        map.insert(&mut txn, "ключ", value.clone());
        array.push_back(&mut txn, value);

        let data = txn.encode_state_as_update_v1(&StateVector::default());
        let decoded = decode_update(&data).unwrap();
        assert!(decoded == Update::decode_v1(&data).unwrap());
    }
}
