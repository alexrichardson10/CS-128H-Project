use crate::backend::quic::frames::crypto::Extension;
use crate::backend::quic::packets::Packet;
use crate::backend::quic::utils::encode_variable_length_integer;
use crate::backend::server::connection::Connection;
use crate::backend::utils::Serialize;

#[derive(Clone, Debug)]
pub struct EncryptedExtensions {
    extensions: Vec<Extension>,
}

#[derive(Clone, Debug)]
pub struct Parameter {
    id: u64,
    data: Vec<u8>,
}

impl Serialize for Parameter {
    fn serialize(&self) -> Vec<u8> {
        let mut result: Vec<u8> = Vec::new();

        result.extend(encode_variable_length_integer(
            8,
            self.id,
        ).unwrap());

        result.extend(encode_variable_length_integer(
            8,
            self.data.len() as u64
        ).unwrap());

        result.extend(self.data.clone());

        result
    }
}

impl Serialize for EncryptedExtensions {
    fn serialize(&self) -> Vec<u8> {
        let mut serialized_extensions: Vec<u8> = Vec::new();

        for extension in &self.extensions {
            serialized_extensions.extend(extension.serialize());
        }

        let extensions_len: u16 = serialized_extensions.len() as u16;

        let mut result: Vec<u8> = Vec::new();

        result.push(((extensions_len >> 8) & 255) as u8);
        result.push((extensions_len & 255) as u8);
        result.extend(serialized_extensions);

        result
    }
}

impl EncryptedExtensions {
    pub fn new(connection: &mut Connection) -> EncryptedExtensions {
        let mut extensions: Vec<Extension> = Vec::new();

        extensions.push(Extension {
            extension_type: 0x0010,
            extension_data: Vec::from([0x00, 0x03, 0x02, 0x68, 0x33])
        });

        let mut parameters: Vec<Parameter> = Vec::new();

        parameters.push(Parameter {
            id: 0x00,
            data: match &connection.packet_history[0] {
                Packet::Initial(i) => i.dc_id.clone(),
                _ => unreachable!(),
            }
        });

        parameters.push(Parameter {
            id: 0x0f,
            data: match &connection.packet_history[0] {
                Packet::Initial(i) => i.dc_id.clone(),
                _ => unreachable!(),
            }
        });

        parameters.push(Parameter {
            id: 0x04,
            // intentionally massive so I don't have to care
            data: encode_variable_length_integer(8, 0xffffff).unwrap()
        });

        parameters.push(Parameter {
            id: 0x06,
            data: encode_variable_length_integer(8, 0xffffff).unwrap()
        });

        parameters.push(Parameter {
            id: 0x07,
            data: encode_variable_length_integer(8, 0xffffff).unwrap()
        });

        parameters.push(Parameter {
            id: 0x08,
            data: encode_variable_length_integer(8, 0xf).unwrap()
        });

        parameters.push(Parameter {
            id: 0x09,
            data: encode_variable_length_integer(8, 0xf).unwrap()
        });

        let mut parameter_data: Vec<u8> = Vec::new();
        for parameter in parameters {
            parameter_data.extend(parameter.serialize());
        }

        extensions.push(Extension {
            extension_type: 0x0039,
            extension_data: parameter_data,
        });

        EncryptedExtensions {
            extensions,
        }
    }
}