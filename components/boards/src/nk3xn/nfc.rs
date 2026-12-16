use lpc55_hal::drivers::pins;

pub type NfcCsPin = pins::Pio1_20;
pub type NfcIrqPin = pins::Pio0_19;

use crate::nk3xn::spi::Spi;
use apps::InitStatus;
use embedded_hal::blocking::i2c::{Read, Write, WriteRead};
use fm11nc08::{Configuration, Register, FM11NC08};
use lpc55_hal::{
    drivers::{pins::Pin, Timer},
    typestates::pin,
    Enabled,
};

pub type OldNfcChip = FM11NC08<
    Spi,
    Pin<NfcCsPin, pin::state::Gpio<pin::gpio::direction::Output>>,
    Pin<NfcIrqPin, pin::state::Gpio<pin::gpio::direction::Input>>,
>;
pub fn try_setup_old_chip(
    spi: Spi,
    gpio: &mut lpc55_hal::Gpio<Enabled>,
    iocon: &mut lpc55_hal::Iocon<Enabled>,
    nfc_irq: Pin<NfcIrqPin, pin::state::Gpio<pin::gpio::direction::Input>>,
    // fm: &mut NfcChip,
    timer: &mut Timer<impl lpc55_hal::peripherals::ctimer::Ctimer<Enabled>>,
    status: &mut InitStatus,
) -> Option<OldNfcChip> {
    // Start unselected.
    let nfc_cs = NfcCsPin::take()
        .unwrap()
        .into_gpio_pin(iocon, gpio)
        .into_output_high();

    let mut fm = FM11NC08::new(spi, nfc_cs, nfc_irq).enabled();

    #[allow(clippy::eq_op, clippy::identity_op)]
    // FIXME: use bitlfags to document what is being configured
    //                      no limit      2mA resistor    3.3V
    const REGU_CONFIG: u8 = (0b11 << 4) | (0b10 << 2) | (0b11 << 0);
    let current_regu_config = fm.read_reg(Register::ReguCfg);
    let current_nfc_config = fm.read_reg(Register::NfcCfg);

    // regu_config gets configured by upstream vendor testing, so we need
    // to additionally test on another value to see if eeprom is configured by us.
    let is_select_int_masked = (current_nfc_config & 1) == 1;

    if current_regu_config == 0xff {
        // No nfc chip connected
        status.insert(InitStatus::NFC_ERROR);
        info!("No NFC chip connected");
        return None;
    }

    let reconfig = (current_regu_config != REGU_CONFIG) || (is_select_int_masked);

    const ENABLE_EEPROM_WRITES: bool = false;

    if reconfig && ENABLE_EEPROM_WRITES {
        // info_now!("{:?}", fm.dump_eeprom() );
        // info_now!("{:?}", fm.dump_registers() );

        info!("writing EEPROM");

        let r = fm.configure(
            Configuration {
                regu: REGU_CONFIG,
                ataq: 0x4400,
                sak1: 0x04,
                sak2: 0x20,
                tl: 0x05,
                // (x[7:4], FSDI[3:0]) . FSDI[2] == 32 byte frame, FSDI[8] == 256 byte frame, 7==128byte
                t0: 0x78,
                // Support different data rates for both directions
                // Support divisor 2 / 212kbps for tx and rx
                ta: 0b10010001,
                // (FWI[b4], SFGI[b4]), (256 * 16 / fc) * 2 ^ value
                tb: 0x78,
                tc: 0x00,
                #[allow(clippy::eq_op, clippy::identity_op)]
                // enable P-on IRQ    14443-4 mode
                // FIXME: use bitlfags to document what is being configured
                nfc: (0b0 << 1) | (0b00 << 2),
            },
            timer,
        );
        if r.is_err() {
            status.insert(InitStatus::NFC_ERROR);
            info!("Eeprom failed.  No NFC chip connected?");
            return None;
        }
    } else {
        info!("EEPROM already initialized.");
    }

    // disable all interrupts except RxStart
    fm.write_reg(Register::AuxIrqMask, 0x00);
    fm.write_reg(
        Register::FifoIrqMask,
        // 0x0
        0xff
        ^ (1 << 3) /* water-level */
        ^ (1 << 1), /* fifo-full */
    );
    fm.write_reg(
        Register::MainIrqMask,
        // 0x0
        0xff ^ fm11nc08::device::Interrupt::RxStart as u8
            ^ fm11nc08::device::Interrupt::RxDone as u8
            ^ fm11nc08::device::Interrupt::TxDone as u8
            ^ fm11nc08::device::Interrupt::Fifo as u8
            ^ fm11nc08::device::Interrupt::Active as u8,
    );

    //                    no limit    rrfcfg .      3.3V
    // let regu_powered = (0b11 << 4) | (0b10 << 2) | (0b11 << 0);
    // fm.write_reg(Register::ReguCfg, regu_powered);

    Some(fm)
}

/// Wraps LPC55 I2C5 to issue `MSTSTOP` and clear sticky bus error flags on NACK/error.
pub struct RecoveringI2c(pub crate::nk3xn::I2C);

impl RecoveringI2c {
    /// Reset the I2C5 master state machine back to Idle after an aborted transfer.
    pub fn recover() {
        let i2c5 = unsafe { &*lpc55_hal::raw::I2C5::ptr() };
        let stat = i2c5.stat.read();
        if stat.mstarbloss().is_arbitration_loss() || stat.mstststperr().is_error() {
            i2c5.stat
                .write(|w| w.mstarbloss().set_bit().mstststperr().set_bit());
        }
        if !stat.mststate().is_idle() {
            i2c5.mstctl.write(|w| w.mststop().stop());
            for _ in 0..10_000 {
                let s = i2c5.stat.read();
                if s.mstpending().is_pending() && s.mststate().is_idle() {
                    break;
                }
            }
        }
    }

    pub fn into_inner(self) -> crate::nk3xn::I2C {
        self.0
    }
}

struct RecoveringI2cRef<'a>(&'a mut crate::nk3xn::I2C);

impl<'a> RecoveringI2cRef<'a> {
    fn run<T>(&mut self, f: impl FnOnce(&mut crate::nk3xn::I2C) -> Result<T, lpc55_hal::drivers::i2c::Error>) -> Result<T, lpc55_hal::drivers::i2c::Error> {
        let res = f(self.0);
        if res.is_err() {
            RecoveringI2c::recover();
        }
        res
    }
}

impl Read for RecoveringI2cRef<'_> {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn read(&mut self, address: u8, buffer: &mut [u8]) -> Result<(), Self::Error> {
        self.run(|i2c| i2c.read(address, buffer))
    }
}

impl Write for RecoveringI2cRef<'_> {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn write(&mut self, address: u8, bytes: &[u8]) -> Result<(), Self::Error> {
        self.run(|i2c| i2c.write(address, bytes))
    }
}

impl WriteRead for RecoveringI2cRef<'_> {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn write_read(
        &mut self,
        address: u8,
        bytes: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.run(|i2c| i2c.write_read(address, bytes, buffer))
    }
}

impl Read for RecoveringI2c {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn read(&mut self, address: u8, buffer: &mut [u8]) -> Result<(), Self::Error> {
        RecoveringI2cRef(&mut self.0).read(address, buffer)
    }
}

impl Write for RecoveringI2c {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn write(&mut self, address: u8, bytes: &[u8]) -> Result<(), Self::Error> {
        RecoveringI2cRef(&mut self.0).write(address, bytes)
    }
}

impl WriteRead for RecoveringI2c {
    type Error = lpc55_hal::drivers::i2c::Error;

    fn write_read(
        &mut self,
        address: u8,
        bytes: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), Self::Error> {
        RecoveringI2cRef(&mut self.0).write_read(address, bytes, buffer)
    }
}

pub type NewNfcChip = fm11nt08c::Fm11nt082c<
    RecoveringI2c,
    Pin<NfcIrqPin, pin::state::Gpio<pin::gpio::direction::Input>>,
    Timer<lpc55_hal::peripherals::ctimer::Ctimer2<Enabled>>,
>;

pub fn try_setup_new(
    i2c: crate::nk3xn::I2C,
    nfc_irq: Pin<NfcIrqPin, pin::state::Gpio<pin::gpio::direction::Input>>,
    timer: Timer<lpc55_hal::peripherals::ctimer::Ctimer2<Enabled>>,
) -> NewNfcChip {
    NewNfcChip::new(RecoveringI2c(i2c), nfc_irq, timer)
}

pub type NfcChip = nfc_device::either::Either<OldNfcChip, NewNfcChip>;

pub fn detect_field_with_new_chip(i2c: &mut crate::nk3xn::I2C) -> bool {
    fm11nt08c::is_field_present(&mut RecoveringI2cRef(i2c))
}
