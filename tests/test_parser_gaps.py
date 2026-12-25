"""Gaps found after Milestone 2."""

import pytest

from tests.helpers import by_address, cfn, cfn_value, tf, tf_value


def test_for_expression_with_arrow_on_a_new_line_keeps_line_numbers():
    result = by_address(tf("""locals {
  names = {
    for k, v in var.input : k
    # a comment, and => in it
      => upper(v)
    if v != ""
  }
}
resource "test_x" "t" {
  text = <<-EOT
    keep
      => this
  EOT
  after = 1
}
"""))
    resource = result["test_x.t"]
    assert resource.at.line == 9
    assert resource.attributes["after"].at.line == 14
    assert resource.attributes["text"].data == "keep\n  => this\n"


def disks(resource):
    return [(d.data, d.at.line) for d in resource.fields["encrypted"]]


def test_terraform_launch_disks():
    result = by_address(tf("""
        resource "aws_launch_template" "t" {
          block_device_mappings {
            device_name = "/dev/sda1"
            ebs {
              encrypted = false
            }
          }
          block_device_mappings {
            ebs {
              volume_size = 1
            }
          }
          block_device_mappings {
            virtual_name = "ephemeral0"
          }
        }
        resource "aws_launch_configuration" "c" {
          root_block_device {
            encrypted = true
          }
          ebs_block_device {
            encrypted = false
          }
        }
    """))
    assert result["aws_launch_template.t"].kind == "ebs_volume"
    assert disks(result["aws_launch_template.t"]) == [(False, 6), (None, 10)]
    assert disks(result["aws_launch_configuration.c"]) == [(True, 20), (False, 23)]


def test_cloudformation_launch_disks():
    result = by_address(cfn("""
        Resources:
          T:
            Type: AWS::EC2::LaunchTemplate
            Properties:
              LaunchTemplateData:
                BlockDeviceMappings:
                  - DeviceName: /dev/sda1
                    Ebs: {Encrypted: false}
                  - VirtualName: ephemeral0
    """))
    assert disks(result["T"]) == [(False, 9)]


@pytest.mark.parametrize("expression", [
    "var.x ? random_password.p.result : null",
    "var.x ? null : random_password.p.result",
    "var.x ? (var.y ? null : aws_a.b.arn) : aws_a.c.arn",
])
def test_conditional_of_references_or_null_is_a_reference(expression):
    assert tf_value(expression).is_reference


def test_other_conditionals():
    assert tf_value('var.x ? "a" : null').is_unresolved
    assert tf_value("var.x ? var.y : null").is_unresolved
    assert tf_value("var.x ? null : null").is_absent


def test_cloudformation_if_with_no_value():
    extra = "  Role:\n    Type: AWS::IAM::Role\nConditions: {}\n"
    assert cfn_value("!If [C, !GetAtt Role.Arn, !Ref AWS::NoValue]", extra).is_reference
    assert cfn_value("!If [C, a, !Ref AWS::NoValue]", extra).is_unresolved
