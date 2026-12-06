use super::*;

#[derive(Debug, Parser)]
pub(crate) struct Transactions {
  #[arg(long, help = "Fetch at most <LIMIT> transactions.")]
  limit: Option<u16>,
}

#[derive(Serialize, Deserialize)]
pub struct Output {
  pub transaction: Txid,
  pub confirmations: i32,
}

impl Transactions {
  pub(crate) fn run(self, wallet: Wallet) -> SubcommandResult {
    let client = wallet.bitcoin_client();

    let mut output = Vec::new();
    for tx in client.call::<Vec<WalletTransactionInfo>>(
      "listtransactions",
      &["*".into(), self.limit.unwrap_or(u16::MAX).into()],
    )? {
      output.push(Output {
        transaction: tx.txid,
        confirmations: tx.confirmations,
      });
    }

    Ok(Some(Box::new(output)))
  }
}
