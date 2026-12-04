use crate::error::Error;
use crate::packet::ident::LIMIT;
use crate::packet::number::Number;
use wire::{Reader, Writer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Parity {
    #[default]
    Zero,
    One,
}

impl Parity {
    pub fn flip(self) -> Self {
        match self {
            Self::Zero => Self::One,
            Self::One => Self::Zero,
        }
    }

    pub fn bit(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
        }
    }
}

impl From<bool> for Parity {
    fn from(set: bool) -> Self {
        if set { Self::One } else { Self::Zero }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Short {
    pub spin: bool,
    pub phase: Parity,
    pub dcid: Vec<u8>,
    pub offset: usize,
}

impl Short {
    pub fn parse(first: u8, reader: &mut Reader, local: usize) -> Result<Self, Error> {
        if local > LIMIT {
            return Err(Error::Length);
        }
        if first & 0x40 == 0 {
            return Err(Error::Fixed);
        }
        let dcid = reader.take(local)?.to_vec();
        let offset = reader.at();
        if reader.left() == 0 {
            return Err(wire::Error::Truncated.into());
        }
        Ok(Self {
            spin: first & 0x20 != 0,
            phase: Parity::from(first & 0x04 != 0),
            dcid,
            offset,
        })
    }

    pub fn write(&self, number: &Number) -> Result<Vec<u8>, Error> {
        number.check()?;
        if self.dcid.len() > LIMIT {
            return Err(Error::Length);
        }
        let spin = u8::from(self.spin) << 5;
        let phase = self.phase.bit() << 2;
        let mut writer = Writer::new();
        writer.byte(0x40 | spin | phase | number.bits());
        writer.put(&self.dcid);
        writer.put(&number.bytes());
        Ok(writer.finish())
    }
}
