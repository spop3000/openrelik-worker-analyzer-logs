import pandas as pd

from src.ssh_analyzer import LinuxSSHAnalysisTask

_INPUT_FILES = [
    {
        "id": 1,
        "uuid": "445027ec76ef42f8a463fdbaf162d2b7",
        "display_name": "secure",
        "extension": "",
        "data_type": "file:generic",
        "path": "test_data/secure",
    }
]


class TestXDays:
    def test_xdays(self):
        days = 1

        lsa = LinuxSSHAnalysisTask(log_year=2018)
        df = lsa.read_logs(input_files=_INPUT_FILES)

        df["dt"] = pd.to_datetime(df["timestamp"], unit="s", origin="unix")
        end_date = df.dt.max()
        start_date = end_date - pd.Timedelta(days=days)
        df_subset = df[(df.dt.between(start_date, end_date))]
        print(df_subset.head())

        print("start date: ", start_date)
        print("end date: ", end_date)
        # df = df.filter()

        assert False
