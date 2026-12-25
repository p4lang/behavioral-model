# Copyright 2024 Marvell Technology, Inc.
# SPDX-FileCopyrightText: 2024 Marvell Technology, Inc.
#
# SPDX-License-Identifier: Apache-2.0

#
# Rupesh Chiluka (rchiluka@marvell.com)
#
#

import runtime_CLI

from functools import wraps
import sys
import os

from pnic_runtime import PnaNic

class PnaNicAPI(runtime_CLI.RuntimeAPI):
    @staticmethod
    def get_thrift_services():
        return [("pna_nic", PnaNic.Client)]

    def __init__(self, pre_type, standard_client, mc_client, pnic_client):
        runtime_CLI.RuntimeAPI.__init__(self, pre_type,
                                        standard_client, mc_client)
        self.pnic_client = pnic_client

    @runtime_CLI.handle_bad_input
    def do_get_time_elapsed(self, line):
        "Get time elapsed (in microseconds) since the nic started: get_time_elapsed"
        print(self.pnic_client.get_time_elapsed_us())

    @runtime_CLI.handle_bad_input
    def do_get_time_since_epoch(self, line):
        "Get time elapsed (in microseconds) since the nic clock's epoch: get_time_since_epoch"
        print(self.pnic_client.get_time_since_epoch_us())

def main():
    args = runtime_CLI.get_parser().parse_args()

    args.pre = runtime_CLI.PreType.none

    services = runtime_CLI.RuntimeAPI.get_thrift_services(args.pre)
    services.extend(PnaNicAPI.get_thrift_services())

    standard_client, mc_client, pnic_client = runtime_CLI.thrift_connect(
        args.thrift_ip, args.thrift_port, services
    )

    runtime_CLI.load_json_config(standard_client, args.json,
                                 runtime_CLI.load_json_extern_meters)

    PnaNicAPI(args.pre, standard_client, mc_client, pnic_client).cmdloop()

if __name__ == '__main__':
    main()
